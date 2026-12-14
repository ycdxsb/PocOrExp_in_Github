# Update 2026-12-14
## CVE-2026-150683
 Incus before 7.7.0 contains an authentication bypass vulnerability that allows restricted TLS certificate holders to impersonate other users by supplying X-Incus-forwarded-* headers on forwarded cluster requests. Attackers can send requests targeting instances on another member with headers claiming local administrator identity, passing permission checks and gaining unrestricted cluster access.

- [https://github.com/googlesky/CVE-2026-150683](https://github.com/googlesky/CVE-2026-150683) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-150683.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-150683.svg)


## CVE-2026-150675
 @better-auth/electron 1.5.0-beta.12 before 1.7.16 and 1.8.0-beta.0 before 1.8.0-beta.5 contains an authentication bypass vulnerability that lets attackers skip two-factor authentication using desktop authorization codes issued before the second factor. Attackers who know a user's password can complete the first factor in the desktop sign-in flow and exchange the code at the electron token endpoint for a full session.

- [https://github.com/hashgraph-online/better-auth-150674-account-takeover](https://github.com/hashgraph-online/better-auth-150674-account-takeover) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/better-auth-150674-account-takeover.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/better-auth-150674-account-takeover.svg)


## CVE-2026-150674
 better-auth 1.3.7 before 1.7.16 and 1.8.0-beta.0 before 1.8.0-beta.5 contains an authentication bypass vulnerability in the emailOTP plugin that allows unauthenticated attackers to reset victims' passwords. Attackers controlling an accent-variant email address can request a reset via requestPasswordResetEmailOTP or forgetPasswordEmailOTP on accent-insensitive databases, receiving the victim's OTP to take over the account.

- [https://github.com/hashgraph-online/better-auth-150674-account-takeover](https://github.com/hashgraph-online/better-auth-150674-account-takeover) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/better-auth-150674-account-takeover.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/better-auth-150674-account-takeover.svg)


## CVE-2026-150649
 Letta through 0.16.8 contains an insecure default configuration in compose.yaml that exposes the letta_db PostgreSQL superuser on port 5432 with default letta/letta credentials. Remote unauthenticated attackers can log in to read and modify every tenant's agents, messages and secrets, and run OS commands via COPY FROM PROGRAM.

- [https://github.com/hashgraph-online/letta-150649-default-database](https://github.com/hashgraph-online/letta-150649-default-database) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/letta-150649-default-database.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/letta-150649-default-database.svg)


## CVE-2026-150603
 Node Version Manager (nvm) is a POSIX-compliant shell function for managing multiple node.js versions. In versions 0.2.0 through 0.41.0, nvm downloads each node.js or io.js archive to a fixed path derived from its name, verifies its checksum there, and then uses it. curl opens its output file only when the response body begins, so the download of an earlier, still running `nvm install` of the same version can open that path after a later install has removed it, and write into it after the later install's checksum has passed, while the archive is extracted. The substituted archive is installed and run, and stays in the cache that `nvm install --offline` uses without a checksum. Exploitation requires an attacker who controls the archive downloads but not `SHASUMS256.txt`, such as a mirror (`NVM_NODEJS_ORG_MIRROR`) that serves archives from a different CDN, redirect target, or caching proxy than its checksums, and two overlapping installs of the same version, which the install lock in 0.40.7 and later prevents unless it was removed by `nvm cache clear`, taken over as stale, or deleted by hand. Version 0.42.0 downloads each archive into a new private temporary directory.

- [https://github.com/hashgraph-online/cve-2026-150603-nvm-checksum-race](https://github.com/hashgraph-online/cve-2026-150603-nvm-checksum-race) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-150603-nvm-checksum-race.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-150603-nvm-checksum-race.svg)


## CVE-2026-150509
 Komodo before 2.4.0 contains a missing authorization vulnerability that allows Read-level users to obtain resource webhook_secret values through GetBuild, GetRepo, GetStack and other read handlers. Attackers can sign forged /listener webhooks with the disclosed secret to run builds, stack deploys, syncs, procedures and actions as the administrator Git Webhook user.

- [https://github.com/begzaad/CVE-2026-150509-poc](https://github.com/begzaad/CVE-2026-150509-poc) :  ![starts](https://img.shields.io/github/stars/begzaad/CVE-2026-150509-poc.svg) ![forks](https://img.shields.io/github/forks/begzaad/CVE-2026-150509-poc.svg)


## CVE-2026-150504
 Wizarr 2025.7.5 before 2026.12.0 contains an authentication bypass vulnerability that allows attackers knowing an admin password to skip the passkey second factor via /complete-2fa. Attackers can submit the password to /login then POST directly to /complete-2fa to obtain an admin session controlling invitations, media server users, and stored credentials.

- [https://github.com/begzaad/CVE-2026-150504-poc](https://github.com/begzaad/CVE-2026-150504-poc) :  ![starts](https://img.shields.io/github/stars/begzaad/CVE-2026-150504-poc.svg) ![forks](https://img.shields.io/github/forks/begzaad/CVE-2026-150504-poc.svg)


## CVE-2026-148857
 OpenEMR before 8.6.0 contains a missing authorization vulnerability in multi_patients_finder_ajax.php and multi_patients_finder.php that lets authenticated low-privilege users access patient data. Attackers lacking the patients/demo ACL can enumerate the full roster via by-name or by-id searches, then retrieve each patient's SSN, DOB, and phone via patient-by-id.

- [https://github.com/N3o-Qwerty/CVE-2026-148857](https://github.com/N3o-Qwerty/CVE-2026-148857) :  ![starts](https://img.shields.io/github/stars/N3o-Qwerty/CVE-2026-148857.svg) ![forks](https://img.shields.io/github/forks/N3o-Qwerty/CVE-2026-148857.svg)


## CVE-2026-147791
 OpenL Studio before 7.0.0 contains an expression language injection vulnerability in TableEditorDispatcher that allows unauthenticated remote attackers to execute arbitrary code by sending a request to a path containing /tableEditor/ under /faces/pages/public/. The dispatcher matches any request URI containing /tableEditor/, concatenates the remaining path into a Jakarta EL method expression and evaluates it, and /faces/pages/public/** is served with authentication disabled, so attackers can invoke arbitrary Java methods and run operating system commands as the OpenL service account.

- [https://github.com/YongSheng109/CVE-2026-147791](https://github.com/YongSheng109/CVE-2026-147791) :  ![starts](https://img.shields.io/github/stars/YongSheng109/CVE-2026-147791.svg) ![forks](https://img.shields.io/github/forks/YongSheng109/CVE-2026-147791.svg)


## CVE-2026-147577
 An improper authentication vulnerability in Fortinet FortiAnalyzer 8.0.1 through 8.0.2, FortiAnalyzer 7.6.8, FortiAnalyzer Cloud 8.0.1 through 8.0.2, FortiAnalyzer Cloud 7.6.8, FortiManager 8.0.1 through 8.0.2, FortiManager 7.6.8, FortiManager Cloud 8.0.1 through 8.0.2, FortiManager Cloud 7.6.8 may allow an unauthenticated attacker to execute unauthorized code or commands via crafted HTTP or HTTPS requests.

- [https://github.com/dexteon/CVE-2026-147577-poc](https://github.com/dexteon/CVE-2026-147577-poc) :  ![starts](https://img.shields.io/github/stars/dexteon/CVE-2026-147577-poc.svg) ![forks](https://img.shields.io/github/forks/dexteon/CVE-2026-147577-poc.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/seifallahhomrani1/CVE-2026-145705](https://github.com/seifallahhomrani1/CVE-2026-145705) :  ![starts](https://img.shields.io/github/stars/seifallahhomrani1/CVE-2026-145705.svg) ![forks](https://img.shields.io/github/forks/seifallahhomrani1/CVE-2026-145705.svg)


## CVE-2026-144982
This issue affects mint: from 0.1.0 before 1.12.0.

- [https://github.com/hashgraph-online/mint-144982-cert-validation](https://github.com/hashgraph-online/mint-144982-cert-validation) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/mint-144982-cert-validation.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/mint-144982-cert-validation.svg)


## CVE-2026-144346
 The JetAppointment (jet-appointments-booking) plugin for WordPress is vulnerable to PHP Object Injection in all versions up to, and including, 2.5.3 via deserialization of untrusted input in the appointment booking submission. The public booking-form endpoint is reachable without authentication (it is served to unauthenticated visitors via wp_ajax_nopriv_ and gated only by a nonce emitted on the public booking page). The submitted appointment JSON is JSON-decoded without sanitizing its 'ID' or 'meta' fields; supplying a non-empty integer 'ID' routes Appointment_Model::save() to update_appointment(), which calls maybe_unserialize() on each attacker-controlled meta value (includes/resources/appointment-model.php:448) — a live object-injection sink. This makes it possible for unauthenticated attackers to inject a PHP Object. No known POP chain is present in the vulnerable software, which means this vulnerability has no impact unless another plugin or theme containing a POP chain is installed on the site; where such a gadget is present (e.g. GuzzleHttp\Cookie\FileCookieJar) it may allow actions such as arbitrary file deletion, sensitive data retrieval, or remote code execution depending on the chain. Preconditions: the companion plugin JetEngine must be active (JetAppointment is inert without it), and the sink is reached only after a booking that passes the form's validation (a valid, available slot) — i.e. a completed booking carrying the attacker's meta, not merely a non-empty 'ID'.

- [https://github.com/im0xfay/CVE-2026-144346](https://github.com/im0xfay/CVE-2026-144346) :  ![starts](https://img.shields.io/github/stars/im0xfay/CVE-2026-144346.svg) ![forks](https://img.shields.io/github/forks/im0xfay/CVE-2026-144346.svg)


## CVE-2026-143951
 A flaw was found in libdbus. When a system service uses libdbus as its D-Bus client library and makes a method call, a local attacker can predict the serial number of that call and send a forged reply as a unicast signal message with a REPLY_SERIAL header. libdbus may treat that forged message as a legitimate reply. Depending on the service, this can allow bypass of authorization checks such as polkit and lead to privilege escalation or loss of confidentiality and integrity.

- [https://github.com/suominen/CVE-2026-143951](https://github.com/suominen/CVE-2026-143951) :  ![starts](https://img.shields.io/github/stars/suominen/CVE-2026-143951.svg) ![forks](https://img.shields.io/github/forks/suominen/CVE-2026-143951.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/Salehswt/Hunt-NemesIISBleedPass](https://github.com/Salehswt/Hunt-NemesIISBleedPass) :  ![starts](https://img.shields.io/github/stars/Salehswt/Hunt-NemesIISBleedPass.svg) ![forks](https://img.shields.io/github/forks/Salehswt/Hunt-NemesIISBleedPass.svg)
- [https://github.com/lubansec/CVE-2026-142748_GUI](https://github.com/lubansec/CVE-2026-142748_GUI) :  ![starts](https://img.shields.io/github/stars/lubansec/CVE-2026-142748_GUI.svg) ![forks](https://img.shields.io/github/forks/lubansec/CVE-2026-142748_GUI.svg)
- [https://github.com/zeallag/NemesIISChecker](https://github.com/zeallag/NemesIISChecker) :  ![starts](https://img.shields.io/github/stars/zeallag/NemesIISChecker.svg) ![forks](https://img.shields.io/github/forks/zeallag/NemesIISChecker.svg)
- [https://github.com/l3tchupkt/NemesIIS-CVE-2026-142748](https://github.com/l3tchupkt/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/l3tchupkt/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/l3tchupkt/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/lubansec/CVE-2026-142748_CVE-2026-105519_GUI](https://github.com/lubansec/CVE-2026-142748_CVE-2026-105519_GUI) :  ![starts](https://img.shields.io/github/stars/lubansec/CVE-2026-142748_CVE-2026-105519_GUI.svg) ![forks](https://img.shields.io/github/forks/lubansec/CVE-2026-142748_CVE-2026-105519_GUI.svg)
- [https://github.com/Continuum-AI-Corp/NemesIIS-CVE-2026-142748-Technical-White-Paper](https://github.com/Continuum-AI-Corp/NemesIIS-CVE-2026-142748-Technical-White-Paper) :  ![starts](https://img.shields.io/github/stars/Continuum-AI-Corp/NemesIIS-CVE-2026-142748-Technical-White-Paper.svg) ![forks](https://img.shields.io/github/forks/Continuum-AI-Corp/NemesIIS-CVE-2026-142748-Technical-White-Paper.svg)
- [https://github.com/kediadz/IIS-Shield](https://github.com/kediadz/IIS-Shield) :  ![starts](https://img.shields.io/github/stars/kediadz/IIS-Shield.svg) ![forks](https://img.shields.io/github/forks/kediadz/IIS-Shield.svg)
- [https://github.com/bilkil53/DotNet_Zafiyetleri_2026](https://github.com/bilkil53/DotNet_Zafiyetleri_2026) :  ![starts](https://img.shields.io/github/stars/bilkil53/DotNet_Zafiyetleri_2026.svg) ![forks](https://img.shields.io/github/forks/bilkil53/DotNet_Zafiyetleri_2026.svg)
- [https://github.com/sardine-web/nemesiis-CVE-2026-142748](https://github.com/sardine-web/nemesiis-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/sardine-web/nemesiis-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/sardine-web/nemesiis-CVE-2026-142748.svg)


## CVE-2026-141128
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/suominen/CVE-2026-141128](https://github.com/suominen/CVE-2026-141128) :  ![starts](https://img.shields.io/github/stars/suominen/CVE-2026-141128.svg) ![forks](https://img.shields.io/github/forks/suominen/CVE-2026-141128.svg)


## CVE-2026-141123
This issue affects NetScaler Console: before 14.1-74.36.

- [https://github.com/foxcornlab/netscaler-scanner](https://github.com/foxcornlab/netscaler-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/netscaler-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/netscaler-scanner.svg)


## CVE-2026-141122
This issue affects NetScaler Console: before 14.1-74.36.

- [https://github.com/foxcornlab/netscaler-scanner](https://github.com/foxcornlab/netscaler-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/netscaler-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/netscaler-scanner.svg)


## CVE-2026-141111
This issue affects NetScaler ADC: before 14.1-73.64, before 13.1-64.43, before 14.1-73.64 FIPS, and before 13.1-37.296 FIPS and NDcPP; NetScaler Gateway: before 14.1-73.64 and before 13.1-64.43.

- [https://github.com/foxcornlab/netscaler-scanner](https://github.com/foxcornlab/netscaler-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/netscaler-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/netscaler-scanner.svg)


## CVE-2026-141110
This issue affects NetScaler SVM: before 14.1-73.64 and before 13.1-64.43.

- [https://github.com/foxcornlab/netscaler-scanner](https://github.com/foxcornlab/netscaler-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/netscaler-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/netscaler-scanner.svg)


## CVE-2026-137827
Users are recommended to upgrade to version 2.4.72, which fixes this issue.

- [https://github.com/suominen/CVE-2026-137827](https://github.com/suominen/CVE-2026-137827) :  ![starts](https://img.shields.io/github/stars/suominen/CVE-2026-137827.svg) ![forks](https://img.shields.io/github/forks/suominen/CVE-2026-137827.svg)


## CVE-2026-136270
The attacker must have access to influence the environment on the target system to exploit this, and must also have access to execute standard setuid programs on that system.

- [https://github.com/suominen/CVE-2026-136270](https://github.com/suominen/CVE-2026-136270) :  ![starts](https://img.shields.io/github/stars/suominen/CVE-2026-136270.svg) ![forks](https://img.shields.io/github/forks/suominen/CVE-2026-136270.svg)
- [https://github.com/Ssss4562/cve-2026-136270-poc](https://github.com/Ssss4562/cve-2026-136270-poc) :  ![starts](https://img.shields.io/github/stars/Ssss4562/cve-2026-136270-poc.svg) ![forks](https://img.shields.io/github/forks/Ssss4562/cve-2026-136270-poc.svg)


## CVE-2026-129515
 In NLnet Labs Unbound, up to and including version 1.26.2, a malicious actor who controls an authoritative server for a delegated zone can crash the resolver with one crafted response to an ANY or RRSIG query. The response places an RRSIG covering CNAME before a CNAME whose RDATA is byte-identical. Unbound's parser leaves a CNAME RRset with no data records, and the response scrubber dereferences its null first-record pointer.

- [https://github.com/suominen/CVE-2026-129515](https://github.com/suominen/CVE-2026-129515) :  ![starts](https://img.shields.io/github/stars/suominen/CVE-2026-129515.svg) ![forks](https://img.shields.io/github/forks/suominen/CVE-2026-129515.svg)


## CVE-2026-118368
 Akaunting 3.3.0 contains a stored cross-site scripting vulnerability in the XLSX item-import workflow. An authenticated Manager can import an item whose name contains HTML. When another authenticated user selects that item while creating a document, Akaunting places the stored name in an invoice or bill line item through Vue v-html, causing attacker-controlled markup to execute in the victim's Akaunting origin.

- [https://github.com/k2nguts/akaunting-3.3.0-stored-xss](https://github.com/k2nguts/akaunting-3.3.0-stored-xss) :  ![starts](https://img.shields.io/github/stars/k2nguts/akaunting-3.3.0-stored-xss.svg) ![forks](https://img.shields.io/github/forks/k2nguts/akaunting-3.3.0-stored-xss.svg)


## CVE-2026-112706
 A permissions issue was addressed with additional restrictions. This issue is fixed in iOS 26.7.2 and iPadOS 26.7.2, iOS 27.2 and iPadOS 27.2, tvOS 27.2, visionOS 27.2, watchOS 27.2. An app may be able to access sensitive user data.

- [https://github.com/DanMianBenMian/CoreMediaPoC](https://github.com/DanMianBenMian/CoreMediaPoC) :  ![starts](https://img.shields.io/github/stars/DanMianBenMian/CoreMediaPoC.svg) ![forks](https://img.shields.io/github/forks/DanMianBenMian/CoreMediaPoC.svg)


## CVE-2026-111182
Unfixed in upstream orjson as of 3.13.0. We are not aware of evidence of exploitation in the wild.

- [https://github.com/dexteon/CVE-2026-111182-poc](https://github.com/dexteon/CVE-2026-111182-poc) :  ![starts](https://img.shields.io/github/stars/dexteon/CVE-2026-111182-poc.svg) ![forks](https://img.shields.io/github/forks/dexteon/CVE-2026-111182-poc.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/tc4dy/CVE-2026-105519-PoC-Exploit](https://github.com/tc4dy/CVE-2026-105519-PoC-Exploit) :  ![starts](https://img.shields.io/github/stars/tc4dy/CVE-2026-105519-PoC-Exploit.svg) ![forks](https://img.shields.io/github/forks/tc4dy/CVE-2026-105519-PoC-Exploit.svg)
- [https://github.com/lubansec/CVE-2026-142748_CVE-2026-105519_GUI](https://github.com/lubansec/CVE-2026-142748_CVE-2026-105519_GUI) :  ![starts](https://img.shields.io/github/stars/lubansec/CVE-2026-142748_CVE-2026-105519_GUI.svg) ![forks](https://img.shields.io/github/forks/lubansec/CVE-2026-142748_CVE-2026-105519_GUI.svg)
- [https://github.com/kediadz/IIS-Shield](https://github.com/kediadz/IIS-Shield) :  ![starts](https://img.shields.io/github/stars/kediadz/IIS-Shield.svg) ![forks](https://img.shields.io/github/forks/kediadz/IIS-Shield.svg)
- [https://github.com/litobro/CVE-2026-105519_check](https://github.com/litobro/CVE-2026-105519_check) :  ![starts](https://img.shields.io/github/stars/litobro/CVE-2026-105519_check.svg) ![forks](https://img.shields.io/github/forks/litobro/CVE-2026-105519_check.svg)
- [https://github.com/3tternp/CVE-2026-105519-IIS-Checker](https://github.com/3tternp/CVE-2026-105519-IIS-Checker) :  ![starts](https://img.shields.io/github/stars/3tternp/CVE-2026-105519-IIS-Checker.svg) ![forks](https://img.shields.io/github/forks/3tternp/CVE-2026-105519-IIS-Checker.svg)
- [https://github.com/basesixtythree/B63-POC-CVE-2026-105519](https://github.com/basesixtythree/B63-POC-CVE-2026-105519) :  ![starts](https://img.shields.io/github/stars/basesixtythree/B63-POC-CVE-2026-105519.svg) ![forks](https://img.shields.io/github/forks/basesixtythree/B63-POC-CVE-2026-105519.svg)
- [https://github.com/fism/nemesiis-host-mitigation](https://github.com/fism/nemesiis-host-mitigation) :  ![starts](https://img.shields.io/github/stars/fism/nemesiis-host-mitigation.svg) ![forks](https://img.shields.io/github/forks/fism/nemesiis-host-mitigation.svg)
- [https://github.com/cloudek-hosting-team/nemesiis-exposure-check](https://github.com/cloudek-hosting-team/nemesiis-exposure-check) :  ![starts](https://img.shields.io/github/stars/cloudek-hosting-team/nemesiis-exposure-check.svg) ![forks](https://img.shields.io/github/forks/cloudek-hosting-team/nemesiis-exposure-check.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/KrisTHL181/diting-temp-root](https://github.com/KrisTHL181/diting-temp-root) :  ![starts](https://img.shields.io/github/stars/KrisTHL181/diting-temp-root.svg) ![forks](https://img.shields.io/github/forks/KrisTHL181/diting-temp-root.svg)


## CVE-2026-99490
   the latter remains a pre-existing issue).

- [https://github.com/Yunnijian/CVE-2026-99490](https://github.com/Yunnijian/CVE-2026-99490) :  ![starts](https://img.shields.io/github/stars/Yunnijian/CVE-2026-99490.svg) ![forks](https://img.shields.io/github/forks/Yunnijian/CVE-2026-99490.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/Yunnijian/CVE-2026-99235](https://github.com/Yunnijian/CVE-2026-99235) :  ![starts](https://img.shields.io/github/stars/Yunnijian/CVE-2026-99235.svg) ![forks](https://img.shields.io/github/forks/Yunnijian/CVE-2026-99235.svg)


## CVE-2026-98432
will be addressed in a separate patch.

- [https://github.com/SonaCreator216/Rootbeer-Mochi](https://github.com/SonaCreator216/Rootbeer-Mochi) :  ![starts](https://img.shields.io/github/stars/SonaCreator216/Rootbeer-Mochi.svg) ![forks](https://img.shields.io/github/forks/SonaCreator216/Rootbeer-Mochi.svg)


## CVE-2026-90898
 transports/v2.1.0 refuses an unauthenticated stdio registration with 403. transports/v2.0.0 still allows it.

- [https://github.com/hashgraph-online/bifrost-90898-gateway-campaign](https://github.com/hashgraph-online/bifrost-90898-gateway-campaign) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/bifrost-90898-gateway-campaign.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/bifrost-90898-gateway-campaign.svg)


## CVE-2026-88965
 Grafana's signup completion endpoint did not verify that the caller controlled the email address supplied in the request. On an instance where user signup is enabled, an unauthenticated attacker could complete signup for an address they did not control: no verification code was required unless email verification was enabled, and when it was, a code previously issued for that address was accepted even if it had already been used or revoked. Where a pending organization invitation existed for that address, the attacker was granted the invited role, up to Organization Administrator, in the inviting organization without possessing the invitation code, and received an authenticated session in the same response. Where the new account already belonged to the inviting organization, the invitation was consumed without granting any role, so the intended recipient could no longer accept it. Instances where user signup is disabled, which is the default configuration, are not affected.

- [https://github.com/ex-cal1bur/CVE-2026-88965](https://github.com/ex-cal1bur/CVE-2026-88965) :  ![starts](https://img.shields.io/github/stars/ex-cal1bur/CVE-2026-88965.svg) ![forks](https://img.shields.io/github/forks/ex-cal1bur/CVE-2026-88965.svg)
- [https://github.com/hashgraph-online/grafana-88965-signup-invite-bypass](https://github.com/hashgraph-online/grafana-88965-signup-invite-bypass) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/grafana-88965-signup-invite-bypass.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/grafana-88965-signup-invite-bypass.svg)


## CVE-2026-88779
This issue affects ADC: before 14.1-73.41, before 13.1-64.28, before 14.1-73.41 FIPS, and before 13.1-37.282; Gateway: before 14.1-73.41 and before 13.1-64.28.

- [https://github.com/Nancyk57/php2shell-ioc](https://github.com/Nancyk57/php2shell-ioc) :  ![starts](https://img.shields.io/github/stars/Nancyk57/php2shell-ioc.svg) ![forks](https://img.shields.io/github/forks/Nancyk57/php2shell-ioc.svg)


## CVE-2026-88235
 Unintended proxy or intermediary ('confused deputy') in Servicing Stack Updates allows an authorized attacker to elevate privileges locally.

- [https://github.com/araizcorp/CVE-2026-88235-DAEDALUS-CBS](https://github.com/araizcorp/CVE-2026-88235-DAEDALUS-CBS) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-88235-DAEDALUS-CBS.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-88235-DAEDALUS-CBS.svg)


## CVE-2026-77622
 Sliver is a command and control framework. Prior to 1.7.6, an HTTP(S) listener using the PNG encoder accepts attacker-controlled PNG dimensions without an effective decoded-size or pixel limit in util/encoders/images.go, while the listener nonce space implemented in server/encoders/encoders.go is small enough to search remotely. An unauthenticated attacker who identifies a valid nonce can submit a highly compressed image to PNGEncoder.Decode, where it expands during png.Decode, exhausting server memory and causing a complete loss of availability. This vulnerability is fixed in 1.7.6.

- [https://github.com/Squ1shification/PNGbomb](https://github.com/Squ1shification/PNGbomb) :  ![starts](https://img.shields.io/github/stars/Squ1shification/PNGbomb.svg) ![forks](https://img.shields.io/github/forks/Squ1shification/PNGbomb.svg)


## CVE-2026-43689
 A permissions issue was addressed with additional restrictions. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, visionOS 27. A malicious app may be able to gain root privileges.

- [https://github.com/glizzy5oblin/rev0ke](https://github.com/glizzy5oblin/rev0ke) :  ![starts](https://img.shields.io/github/stars/glizzy5oblin/rev0ke.svg) ![forks](https://img.shields.io/github/forks/glizzy5oblin/rev0ke.svg)


## CVE-2026-23520
 Arcane provides modern docker management. Prior to 1.13.0, Arcane has a command injection in the updater service. Arcane’s updater service supported lifecycle labels com.getarcaneapp.arcane.lifecycle.pre-update and com.getarcaneapp.arcane.lifecycle.post-update that allowed defining a command to run before or after a container update. The label value is passed directly to /bin/sh -c without sanitization or validation. Because any authenticated user (not limited to administrators) can create projects through the API, an attacker can create a project that specifies one of these lifecycle labels with a malicious command. When an administrator later triggers a container update (either manually or via scheduled update checks), Arcane reads the lifecycle label and executes its value as a shell command inside the container. This vulnerability is fixed in 1.13.0.

- [https://github.com/parosh-sec/CVE-2026-23520](https://github.com/parosh-sec/CVE-2026-23520) :  ![starts](https://img.shields.io/github/stars/parosh-sec/CVE-2026-23520.svg) ![forks](https://img.shields.io/github/forks/parosh-sec/CVE-2026-23520.svg)


## CVE-2026-18407
 node-wkhtmltopdf versions 0.3.0 through 0.4.0 derive command-line option names from arbitrary options-object keys and, on macOS and Linux, join the resulting arguments into a command interpreted by a shell. An attacker who can cause a consuming application to pass an attacker-controlled options object can use shell metacharacters in an option name to execute commands with the Node.js process privileges.

- [https://github.com/hashgraph-online/wkhtmltopdf-18407-command-injection](https://github.com/hashgraph-online/wkhtmltopdf-18407-command-injection) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/wkhtmltopdf-18407-command-injection.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/wkhtmltopdf-18407-command-injection.svg)


## CVE-2026-13341
 A vulnerability exists in the Kong Konnect Model Context Protocol (MCP) server prior to version 1.0.0, which could allow a remote attacker to perform an indirect prompt injection attack and execute unintended API requests.

- [https://github.com/cokovali10-sketch/BlackBoxGate](https://github.com/cokovali10-sketch/BlackBoxGate) :  ![starts](https://img.shields.io/github/stars/cokovali10-sketch/BlackBoxGate.svg) ![forks](https://img.shields.io/github/forks/cokovali10-sketch/BlackBoxGate.svg)


## CVE-2026-9198
 IBM Langflow OSS 1.0.0 through 1.10.0 allows unauthenticated attackers to chain /api/v1/auto_login (mints SUPERUSER tokens to any network caller) with /api/v1/validate/code (executes user code via exec()) to achieve full RCE on default Langflow deployments

- [https://github.com/RiadhBenlamine/CVE-2026-9198-exploit](https://github.com/RiadhBenlamine/CVE-2026-9198-exploit) :  ![starts](https://img.shields.io/github/stars/RiadhBenlamine/CVE-2026-9198-exploit.svg) ![forks](https://img.shields.io/github/forks/RiadhBenlamine/CVE-2026-9198-exploit.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/seele0019/CVE-2026-43499-HBN-AL10-KernelSU](https://github.com/seele0019/CVE-2026-43499-HBN-AL10-KernelSU) :  ![starts](https://img.shields.io/github/stars/seele0019/CVE-2026-43499-HBN-AL10-KernelSU.svg) ![forks](https://img.shields.io/github/forks/seele0019/CVE-2026-43499-HBN-AL10-KernelSU.svg)
- [https://github.com/VastCoreOS3/GhostLock_CVE_2026-43499-4.19_alioth](https://github.com/VastCoreOS3/GhostLock_CVE_2026-43499-4.19_alioth) :  ![starts](https://img.shields.io/github/stars/VastCoreOS3/GhostLock_CVE_2026-43499-4.19_alioth.svg) ![forks](https://img.shields.io/github/forks/VastCoreOS3/GhostLock_CVE_2026-43499-4.19_alioth.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/dexteon/CVE-2026-142748-poc](https://github.com/dexteon/CVE-2026-142748-poc) :  ![starts](https://img.shields.io/github/stars/dexteon/CVE-2026-142748-poc.svg) ![forks](https://img.shields.io/github/forks/dexteon/CVE-2026-142748-poc.svg)
- [https://github.com/RetroHoboSpot/Audit-CVE-2026-142748](https://github.com/RetroHoboSpot/Audit-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/RetroHoboSpot/Audit-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/RetroHoboSpot/Audit-CVE-2026-142748.svg)
- [https://github.com/CoreUpdate-com/CVE-2026-142748-selfassessment](https://github.com/CoreUpdate-com/CVE-2026-142748-selfassessment) :  ![starts](https://img.shields.io/github/stars/CoreUpdate-com/CVE-2026-142748-selfassessment.svg) ![forks](https://img.shields.io/github/forks/CoreUpdate-com/CVE-2026-142748-selfassessment.svg)
- [https://github.com/markmini1234/CVE-2026-142748-EXP](https://github.com/markmini1234/CVE-2026-142748-EXP) :  ![starts](https://img.shields.io/github/stars/markmini1234/CVE-2026-142748-EXP.svg) ![forks](https://img.shields.io/github/forks/markmini1234/CVE-2026-142748-EXP.svg)
- [https://github.com/MorphyKutay/CVE-2026-142748-POC](https://github.com/MorphyKutay/CVE-2026-142748-POC) :  ![starts](https://img.shields.io/github/stars/MorphyKutay/CVE-2026-142748-POC.svg) ![forks](https://img.shields.io/github/forks/MorphyKutay/CVE-2026-142748-POC.svg)
- [https://github.com/turturikaboy87/NEMESIIS-CVE-2026-142748](https://github.com/turturikaboy87/NEMESIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/turturikaboy87/NEMESIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/turturikaboy87/NEMESIIS-CVE-2026-142748.svg)
- [https://github.com/MHT-LAB/nemesiis-cve-2026-142748](https://github.com/MHT-LAB/nemesiis-cve-2026-142748) :  ![starts](https://img.shields.io/github/stars/MHT-LAB/nemesiis-cve-2026-142748.svg) ![forks](https://img.shields.io/github/forks/MHT-LAB/nemesiis-cve-2026-142748.svg)
- [https://github.com/imSoHot/cve-2026-142748-check](https://github.com/imSoHot/cve-2026-142748-check) :  ![starts](https://img.shields.io/github/stars/imSoHot/cve-2026-142748-check.svg) ![forks](https://img.shields.io/github/forks/imSoHot/cve-2026-142748-check.svg)
- [https://github.com/RekhanshRajput/CVE-2026-142748-IIS](https://github.com/RekhanshRajput/CVE-2026-142748-IIS) :  ![starts](https://img.shields.io/github/stars/RekhanshRajput/CVE-2026-142748-IIS.svg) ![forks](https://img.shields.io/github/forks/RekhanshRajput/CVE-2026-142748-IIS.svg)
- [https://github.com/araizcorp/CVE-2026-142748-ORPHEUS-IIS](https://github.com/araizcorp/CVE-2026-142748-ORPHEUS-IIS) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-142748-ORPHEUS-IIS.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-142748-ORPHEUS-IIS.svg)
- [https://github.com/Tokami05/NemesIIS-CVE-2026-142748](https://github.com/Tokami05/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Tokami05/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Tokami05/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/davisdre/cve-2026-142748-az-checker](https://github.com/davisdre/cve-2026-142748-az-checker) :  ![starts](https://img.shields.io/github/stars/davisdre/cve-2026-142748-az-checker.svg) ![forks](https://img.shields.io/github/forks/davisdre/cve-2026-142748-az-checker.svg)
- [https://github.com/m4nbat/iis-exploit-checker-cve-2026-142748-](https://github.com/m4nbat/iis-exploit-checker-cve-2026-142748-) :  ![starts](https://img.shields.io/github/stars/m4nbat/iis-exploit-checker-cve-2026-142748-.svg) ![forks](https://img.shields.io/github/forks/m4nbat/iis-exploit-checker-cve-2026-142748-.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/LiliNothere/CVE-2026-109618](https://github.com/LiliNothere/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/LiliNothere/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/LiliNothere/CVE-2026-109618.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)


## CVE-2025-53770
Microsoft is preparing and fully testing a comprehensive update to address this vulnerability.  In the meantime, please make sure that the mitigation provided in this CVE documentation is in place so that you are protected from exploitation.

- [https://github.com/Monroviacommonbean517/webframe](https://github.com/Monroviacommonbean517/webframe) :  ![starts](https://img.shields.io/github/stars/Monroviacommonbean517/webframe.svg) ![forks](https://img.shields.io/github/forks/Monroviacommonbean517/webframe.svg)


## CVE-2025-48827
 vBulletin 5.0.0 through 5.7.5 and 6.0.0 through 6.0.3 allows unauthenticated users to invoke protected API controllers' methods when running on PHP 8.1 or later, as demonstrated by the /api.php?method=protectedMethod pattern, as exploited in the wild in May 2025.

- [https://github.com/Monroviacommonbean517/webframe](https://github.com/Monroviacommonbean517/webframe) :  ![starts](https://img.shields.io/github/stars/Monroviacommonbean517/webframe.svg) ![forks](https://img.shields.io/github/forks/Monroviacommonbean517/webframe.svg)


## CVE-2025-20730
 In preloader, there is a possible escalation of privilege due to an insecure default value. This could lead to local escalation of privilege if a malicious actor has already obtained the System privilege. User interaction is not needed for exploitation. Patch ID: ALPS10068463; Issue ID: MSV-4141.

- [https://github.com/ELF-RC/mtk_dtbo_toolkit](https://github.com/ELF-RC/mtk_dtbo_toolkit) :  ![starts](https://img.shields.io/github/stars/ELF-RC/mtk_dtbo_toolkit.svg) ![forks](https://img.shields.io/github/forks/ELF-RC/mtk_dtbo_toolkit.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2024-36401
Versions 2.22.6, 2.23.6, 2.24.4, and 2.25.2 contain a patch for the issue. A workaround exists by removing the `gt-complex-x.y.jar` file from the GeoServer where `x.y` is the GeoTools version (e.g., `gt-complex-31.1.jar` if running GeoServer 2.25.1). This will remove the vulnerable code from GeoServer but may break some GeoServer functionality or prevent GeoServer from deploying if the gt-complex module is needed.

- [https://github.com/Monroviacommonbean517/webframe](https://github.com/Monroviacommonbean517/webframe) :  ![starts](https://img.shields.io/github/stars/Monroviacommonbean517/webframe.svg) ![forks](https://img.shields.io/github/forks/Monroviacommonbean517/webframe.svg)


## CVE-2024-9047
 The WordPress File Upload plugin for WordPress is vulnerable to Path Traversal in all versions up to, and including, 4.24.11 via wfu_file_downloader.php. This makes it possible for unauthenticated attackers to read or delete files outside of the originally intended directory. Successful exploitation requires the targeted WordPress installation to be using PHP 7.4 or earlier.

- [https://github.com/Monroviacommonbean517/webframe](https://github.com/Monroviacommonbean517/webframe) :  ![starts](https://img.shields.io/github/stars/Monroviacommonbean517/webframe.svg) ![forks](https://img.shields.io/github/forks/Monroviacommonbean517/webframe.svg)


## CVE-2024-6387
 A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.

- [https://github.com/CiderAndWhisky/regression-scanner](https://github.com/CiderAndWhisky/regression-scanner) :  ![starts](https://img.shields.io/github/stars/CiderAndWhisky/regression-scanner.svg) ![forks](https://img.shields.io/github/forks/CiderAndWhisky/regression-scanner.svg)


## CVE-2024-3094
Through a series of complex obfuscations, the liblzma build process extracts a prebuilt object file from a disguised test file existing in the source code, which is then used to modify specific functions in the liblzma code. This results in a modified liblzma library that can be used by any software linked against this library, intercepting and modifying the data interaction with this library.

- [https://github.com/yyerenburh/xz-cve-2024-3094-audit](https://github.com/yyerenburh/xz-cve-2024-3094-audit) :  ![starts](https://img.shields.io/github/stars/yyerenburh/xz-cve-2024-3094-audit.svg) ![forks](https://img.shields.io/github/forks/yyerenburh/xz-cve-2024-3094-audit.svg)


## CVE-2024-1086
We recommend upgrading past commit f342de4e2f33e0e39165d8639387aa6c19dff660.

- [https://github.com/JashanVirk07/cve-2024-1086-project](https://github.com/JashanVirk07/cve-2024-1086-project) :  ![starts](https://img.shields.io/github/stars/JashanVirk07/cve-2024-1086-project.svg) ![forks](https://img.shields.io/github/forks/JashanVirk07/cve-2024-1086-project.svg)


## CVE-2023-46604
which fixes this issue.

- [https://github.com/Abdelhalim-Mostafa/CyberDefenders-OpenWire](https://github.com/Abdelhalim-Mostafa/CyberDefenders-OpenWire) :  ![starts](https://img.shields.io/github/stars/Abdelhalim-Mostafa/CyberDefenders-OpenWire.svg) ![forks](https://img.shields.io/github/forks/Abdelhalim-Mostafa/CyberDefenders-OpenWire.svg)


## CVE-2023-34362
 In Progress MOVEit Transfer before 2021.0.6 (13.0.6), 2021.1.4 (13.1.4), 2022.0.4 (14.0.4), 2022.1.5 (14.1.5), and 2023.0.1 (15.0.1), a SQL injection vulnerability has been found in the MOVEit Transfer web application that could allow an unauthenticated attacker to gain access to MOVEit Transfer's database. Depending on the database engine being used (MySQL, Microsoft SQL Server, or Azure SQL), an attacker may be able to infer information about the structure and contents of the database, and execute SQL statements that alter or delete database elements. NOTE: this is exploited in the wild in May and June 2023; exploitation of unpatched systems can occur via HTTP or HTTPS. All versions (e.g., 2020.0 and 2019x) before the five explicitly mentioned versions are affected, including older unsupported versions.

- [https://github.com/Seif-Abdelhamid/moveit-iis-scoper](https://github.com/Seif-Abdelhamid/moveit-iis-scoper) :  ![starts](https://img.shields.io/github/stars/Seif-Abdelhamid/moveit-iis-scoper.svg) ![forks](https://img.shields.io/github/forks/Seif-Abdelhamid/moveit-iis-scoper.svg)


## CVE-2023-33107
 Memory corruption in Graphics Linux while assigning shared virtual memory region during IOCTL call.

- [https://github.com/lokey0905/nokia34-cve-2023-33107](https://github.com/lokey0905/nokia34-cve-2023-33107) :  ![starts](https://img.shields.io/github/stars/lokey0905/nokia34-cve-2023-33107.svg) ![forks](https://img.shields.io/github/forks/lokey0905/nokia34-cve-2023-33107.svg)


## CVE-2023-20696
 In preloader, there is a possible out of bounds write due to a missing bounds check. This could lead to local escalation of privilege with System execution privileges needed. User interaction is not needed for exploitation. Patch ID: ALPS07856356 / ALPS07874388 (For MT6880 and MT6890 only); Issue ID: ALPS07856356 / ALPS07874388 (For MT6880 and MT6890 only).

- [https://github.com/ELF-RC/mtk_dtbo_toolkit](https://github.com/ELF-RC/mtk_dtbo_toolkit) :  ![starts](https://img.shields.io/github/stars/ELF-RC/mtk_dtbo_toolkit.svg) ![forks](https://img.shields.io/github/forks/ELF-RC/mtk_dtbo_toolkit.svg)


## CVE-2022-42889
 Apache Commons Text performs variable interpolation, allowing properties to be dynamically evaluated and expanded. The standard format for interpolation is "${prefix:name}", where "prefix" is used to locate an instance of org.apache.commons.text.lookup.StringLookup that performs the interpolation. Starting with version 1.5 and continuing through 1.9, the set of default Lookup instances included interpolators that could result in arbitrary code execution or contact with remote servers. These lookups are: - "script" - execute expressions using the JVM script execution engine (javax.script) - "dns" - resolve dns records - "url" - load values from urls, including from remote servers Applications using the interpolation defaults in the affected versions may be vulnerable to remote code execution or unintentional contact with remote servers if untrusted configuration values are used. Users are recommended to upgrade to Apache Commons Text 1.10.0, which disables the problematic interpolators by default.

- [https://github.com/khongminh1996/CVE-Security-Research](https://github.com/khongminh1996/CVE-Security-Research) :  ![starts](https://img.shields.io/github/stars/khongminh1996/CVE-Security-Research.svg) ![forks](https://img.shields.io/github/forks/khongminh1996/CVE-Security-Research.svg)


## CVE-2022-22965
 A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding. The specific exploit requires the application to run on Tomcat as a WAR deployment. If the application is deployed as a Spring Boot executable jar, i.e. the default, it is not vulnerable to the exploit. However, the nature of the vulnerability is more general, and there may be other ways to exploit it.

- [https://github.com/K3ysTr0K3R/CVE-2022-22965](https://github.com/K3ysTr0K3R/CVE-2022-22965) :  ![starts](https://img.shields.io/github/stars/K3ysTr0K3R/CVE-2022-22965.svg) ![forks](https://img.shields.io/github/forks/K3ysTr0K3R/CVE-2022-22965.svg)


## CVE-2022-2296
 Use after free in Chrome OS Shell in Google Chrome on Chrome OS prior to 103.0.5060.114 allowed a remote attacker who convinced a user to engage in specific user interactions to potentially exploit heap corruption via direct UI interactions.

- [https://github.com/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965](https://github.com/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965) :  ![starts](https://img.shields.io/github/stars/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965.svg) ![forks](https://img.shields.io/github/forks/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965.svg)


## CVE-2021-43798
 Grafana is an open-source platform for monitoring and observability. Grafana versions 8.0.0-beta1 through 8.3.0 (except for patched versions) iss vulnerable to directory traversal, allowing access to local files. The vulnerable URL path is: `grafana_host_url/public/plugins//`, where is the plugin ID for any installed plugin. At no time has Grafana Cloud been vulnerable. Users are advised to upgrade to patched versions 8.0.7, 8.1.8, 8.2.7, or 8.3.1. The GitHub Security Advisory contains more information about vulnerable URL paths, mitigation, and the disclosure timeline.

- [https://github.com/Squ1shification/Grafana-Plugin-Enumerator](https://github.com/Squ1shification/Grafana-Plugin-Enumerator) :  ![starts](https://img.shields.io/github/stars/Squ1shification/Grafana-Plugin-Enumerator.svg) ![forks](https://img.shields.io/github/forks/Squ1shification/Grafana-Plugin-Enumerator.svg)


## CVE-2021-42574
 An issue was discovered in the Bidirectional Algorithm in the Unicode Specification through 14.0. It permits the visual reordering of characters via control sequences, which can be used to craft source code that renders different logic than the logical ordering of tokens ingested by compilers and interpreters. Adversaries can leverage this to encode source code for compilers accepting Unicode such that targeted vulnerabilities are introduced invisibly to human reviewers. NOTE: the Unicode Consortium offers the following alternative approach to presenting this concern. An issue is noted in the nature of international text that can affect applications that implement support for The Unicode Standard and the Unicode Bidirectional Algorithm (all versions). Due to text display behavior when text includes left-to-right and right-to-left characters, the visual order of tokens may be different from their logical order. Additionally, control characters needed to fully support the requirements of bidirectional text can further obfuscate the logical order of tokens. Unless mitigated, an adversary could craft source code such that the ordering of tokens perceived by human reviewers does not match what will be processed by a compiler/interpreter/etc. The Unicode Consortium has documented this class of vulnerability in its document, Unicode Technical Report #36, Unicode Security Considerations. The Unicode Consortium also provides guidance on mitigations for this class of issues in Unicode Technical Standard #39, Unicode Security Mechanisms, and in Unicode Standard Annex #31, Unicode Identifier and Pattern Syntax. Also, the BIDI specification allows applications to tailor the implementation in ways that can mitigate misleading visual reordering in program text; see HL4 in Unicode Standard Annex #9, Unicode Bidirectional Algorithm.

- [https://github.com/hermanndiamond-jpg/certified-pdf-to-llm-dataset-engine](https://github.com/hermanndiamond-jpg/certified-pdf-to-llm-dataset-engine) :  ![starts](https://img.shields.io/github/stars/hermanndiamond-jpg/certified-pdf-to-llm-dataset-engine.svg) ![forks](https://img.shields.io/github/forks/hermanndiamond-jpg/certified-pdf-to-llm-dataset-engine.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/r0otk3r/CVE-2021-41773](https://github.com/r0otk3r/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/r0otk3r/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/r0otk3r/CVE-2021-41773.svg)
- [https://github.com/Mahfujurjust/CVE-2021-41773](https://github.com/Mahfujurjust/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/Mahfujurjust/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/Mahfujurjust/CVE-2021-41773.svg)


## CVE-2019-13358
 lib/DocumentToText.php in OpenCats before 0.9.4-3 has XXE that allows remote users to read files on the underlying operating system. The attacker must upload a file in the docx or odt format.

- [https://github.com/DevBlocks42/CVE-2019-13358](https://github.com/DevBlocks42/CVE-2019-13358) :  ![starts](https://img.shields.io/github/stars/DevBlocks42/CVE-2019-13358.svg) ![forks](https://img.shields.io/github/forks/DevBlocks42/CVE-2019-13358.svg)


## CVE-2019-2215
 A use-after-free in binder.c allows an elevation of privilege from an application to the Linux Kernel. No user interaction is required to exploit this vulnerability, however exploitation does require either the installation of a malicious local application or a separate vulnerability in a network facing application.Product: AndroidAndroid ID: A-141720095

- [https://github.com/wzjwzjsd/cve-2019-2215-sagit-temp-root](https://github.com/wzjwzjsd/cve-2019-2215-sagit-temp-root) :  ![starts](https://img.shields.io/github/stars/wzjwzjsd/cve-2019-2215-sagit-temp-root.svg) ![forks](https://img.shields.io/github/forks/wzjwzjsd/cve-2019-2215-sagit-temp-root.svg)


## CVE-2015-3306
 The mod_copy module in ProFTPD 1.3.5 allows remote attackers to read and write to arbitrary files via the site cpfr and site cpto commands.

- [https://github.com/RootedByVivek/kenobi-thm-writeup](https://github.com/RootedByVivek/kenobi-thm-writeup) :  ![starts](https://img.shields.io/github/stars/RootedByVivek/kenobi-thm-writeup.svg) ![forks](https://img.shields.io/github/forks/RootedByVivek/kenobi-thm-writeup.svg)

