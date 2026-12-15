# Update 2026-12-15
## CVE-2026-150704
 Gin through 1.12.0 contains an improper input validation vulnerability that allows unauthenticated remote attackers to bypass struct-tag validation because bsonBinding.BindBody in binding/bson.go skips validate(obj). Attackers can send request bodies with Content-Type application/bson to handlers using ShouldBind or Bind so the application accepts values violating binding tags like required or max.

- [https://github.com/1337Skid/CVE-2026-150704](https://github.com/1337Skid/CVE-2026-150704) :  ![starts](https://img.shields.io/github/stars/1337Skid/CVE-2026-150704.svg) ![forks](https://img.shields.io/github/forks/1337Skid/CVE-2026-150704.svg)


## CVE-2026-150678
 Gitoxide gix before 0.91.0 contains a trust bypass vulnerability in ThreadSafeRepository::open_from_paths that keeps repository-local config at full trust after worktree-induced trust demotion. Attackers supplying a repository with a foreign or missing worktree can have filter drivers, core.sshCommand, or credential.helper honored, executing commands during checkout or filtering.

- [https://github.com/hashgraph-online/gix-150678-trust-bypass](https://github.com/hashgraph-online/gix-150678-trust-bypass) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/gix-150678-trust-bypass.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/gix-150678-trust-bypass.svg)


## CVE-2026-150674
 better-auth 1.3.7 before 1.7.16 and 1.8.0-beta.0 before 1.8.0-beta.5 contains an authentication bypass vulnerability in the emailOTP plugin that allows unauthenticated attackers to reset victims' passwords. Attackers controlling an accent-variant email address can request a reset via requestPasswordResetEmailOTP or forgetPasswordEmailOTP on accent-insensitive databases, receiving the victim's OTP to take over the account.

- [https://github.com/googlesky/CVE-2026-150674](https://github.com/googlesky/CVE-2026-150674) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-150674.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-150674.svg)


## CVE-2026-150648
 SGLang 0.5.9 through 1.0.0 with the Mori disaggregation backend contains a missing authentication vulnerability in MoriKVManager's bootstrap worker, which accepts REGISTER and TRANSFER messages from any peer. Network-adjacent attackers can read the ZMQ socket address from the bootstrap /route endpoint and send uncapped registration frames to exhaust prefill memory or forge transfer entries.

- [https://github.com/hashgraph-online/sglang-mori-150648](https://github.com/hashgraph-online/sglang-mori-150648) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/sglang-mori-150648.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/sglang-mori-150648.svg)


## CVE-2026-150471
 A vulnerability was detected in modified eCommerce Shopsoftware up to 3.3.0. Affected by this vulnerability is an unknown functionality of the file admin/module_export.php of the component Admin Module Configuration. Performing a manipulation of the argument configuration results in sql injection. It is possible to initiate the attack remotely. The exploit is now public and may be used. The patch is named 0337f941e3db3d035f8d947d8bea86de80a75de3. To fix this issue, it is recommended to deploy a patch.

- [https://github.com/domcabral9/modified-shop-3.3.0-sqli-admin-module-export](https://github.com/domcabral9/modified-shop-3.3.0-sqli-admin-module-export) :  ![starts](https://img.shields.io/github/stars/domcabral9/modified-shop-3.3.0-sqli-admin-module-export.svg) ![forks](https://img.shields.io/github/forks/domcabral9/modified-shop-3.3.0-sqli-admin-module-export.svg)


## CVE-2026-150469
 A weakness has been identified in modified eCommerce Shopsoftware up to 3.3.0. This impacts an unknown function of the file admin/countries.php of the component Countries Administrative Panel. This manipulation of the argument countries_name causes cross site scripting. The attack is possible to be carried out remotely. The exploit has been made available to the public and could be used for attacks. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/domcabral9/modified-shop-3.3.0-stored-xss-admin-countries](https://github.com/domcabral9/modified-shop-3.3.0-stored-xss-admin-countries) :  ![starts](https://img.shields.io/github/stars/domcabral9/modified-shop-3.3.0-stored-xss-admin-countries.svg) ![forks](https://img.shields.io/github/forks/domcabral9/modified-shop-3.3.0-stored-xss-admin-countries.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/dexteon/cve-2026-145705-iis2bleed-poc](https://github.com/dexteon/cve-2026-145705-iis2bleed-poc) :  ![starts](https://img.shields.io/github/stars/dexteon/cve-2026-145705-iis2bleed-poc.svg) ![forks](https://img.shields.io/github/forks/dexteon/cve-2026-145705-iis2bleed-poc.svg)
- [https://github.com/GitJump/NemesIIS-Triage](https://github.com/GitJump/NemesIIS-Triage) :  ![starts](https://img.shields.io/github/stars/GitJump/NemesIIS-Triage.svg) ![forks](https://img.shields.io/github/forks/GitJump/NemesIIS-Triage.svg)
- [https://github.com/realarna/checkmk-iis-cve](https://github.com/realarna/checkmk-iis-cve) :  ![starts](https://img.shields.io/github/stars/realarna/checkmk-iis-cve.svg) ![forks](https://img.shields.io/github/forks/realarna/checkmk-iis-cve.svg)


## CVE-2026-143532
5874 ms with the full check every time).

- [https://github.com/dexteon/CVE-2026-143532-poc](https://github.com/dexteon/CVE-2026-143532-poc) :  ![starts](https://img.shields.io/github/stars/dexteon/CVE-2026-143532-poc.svg) ![forks](https://img.shields.io/github/forks/dexteon/CVE-2026-143532-poc.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/cuiwenyuan/DotNet.NemesIIS.Hot.Fix](https://github.com/cuiwenyuan/DotNet.NemesIIS.Hot.Fix) :  ![starts](https://img.shields.io/github/stars/cuiwenyuan/DotNet.NemesIIS.Hot.Fix.svg) ![forks](https://img.shields.io/github/forks/cuiwenyuan/DotNet.NemesIIS.Hot.Fix.svg)
- [https://github.com/Khatim-Aly/nemesIIS-poc](https://github.com/Khatim-Aly/nemesIIS-poc) :  ![starts](https://img.shields.io/github/stars/Khatim-Aly/nemesIIS-poc.svg) ![forks](https://img.shields.io/github/forks/Khatim-Aly/nemesIIS-poc.svg)
- [https://github.com/CaptainAI-Labs/CVE-2026-142748-public](https://github.com/CaptainAI-Labs/CVE-2026-142748-public) :  ![starts](https://img.shields.io/github/stars/CaptainAI-Labs/CVE-2026-142748-public.svg) ![forks](https://img.shields.io/github/forks/CaptainAI-Labs/CVE-2026-142748-public.svg)
- [https://github.com/Tunc34/nemesiis-check](https://github.com/Tunc34/nemesiis-check) :  ![starts](https://img.shields.io/github/stars/Tunc34/nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/Tunc34/nemesiis-check.svg)
- [https://github.com/NCBrady/NemesIIS](https://github.com/NCBrady/NemesIIS) :  ![starts](https://img.shields.io/github/stars/NCBrady/NemesIIS.svg) ![forks](https://img.shields.io/github/forks/NCBrady/NemesIIS.svg)
- [https://github.com/mrmtwoj/Windows-IIS-Security-Assessment](https://github.com/mrmtwoj/Windows-IIS-Security-Assessment) :  ![starts](https://img.shields.io/github/stars/mrmtwoj/Windows-IIS-Security-Assessment.svg) ![forks](https://img.shields.io/github/forks/mrmtwoj/Windows-IIS-Security-Assessment.svg)


## CVE-2026-142383
 An improper limitation of a pathname to a restricted directory ('path traversal') vulnerability in Fortinet FortiWeb 8.0.2 through 8.0.5, FortiWeb 7.6.5 through 7.6.9, FortiWeb 7.4.10 through 7.4.12, FortiWeb 7.2.12 may allow a remote unauthenticated attacker to bypass the authentication and execute any requests as an administrator.

- [https://github.com/pouyadarabi/CVE-2026-142383](https://github.com/pouyadarabi/CVE-2026-142383) :  ![starts](https://img.shields.io/github/stars/pouyadarabi/CVE-2026-142383.svg) ![forks](https://img.shields.io/github/forks/pouyadarabi/CVE-2026-142383.svg)


## CVE-2026-141275
 Missing authentication in Ivanti Virtual Traffic Manager before version 22.9R7 allows a remote unauthenticated attacker to bypass administrator authentication, resulting in full administrative access to the application.

- [https://github.com/ex-cal1bur/CVE-2026-141275](https://github.com/ex-cal1bur/CVE-2026-141275) :  ![starts](https://img.shields.io/github/stars/ex-cal1bur/CVE-2026-141275.svg) ![forks](https://img.shields.io/github/forks/ex-cal1bur/CVE-2026-141275.svg)


## CVE-2026-141110
This issue affects NetScaler SVM: before 14.1-73.64 and before 13.1-64.43.

- [https://github.com/dinosn/CVE-2026-141110](https://github.com/dinosn/CVE-2026-141110) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-141110.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-141110.svg)


## CVE-2026-140097
 Vite is a frontend tooling framework for JavaScript. From 4.0.0 until 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7 in Vite, and prior to 1.5.1 in vite-plus, a network-exposed development server embeds request-derived module identifiers from the __vite-browser-external:suffix and __vite-optional-peer-dep:suffix virtual modules into trusted generated JavaScript without escaping. A remote unauthenticated attacker can inject an import that adds an outside file to the server.fs module allow list and can reach server-side evaluation through new Worker or import.meta.glob processing, allowing disclosure of local files and arbitrary code execution in the development-server process. This issue is fixed in Vite 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7, and in vite-plus 1.5.1.

- [https://github.com/radvansec/CVE-2026-140097](https://github.com/radvansec/CVE-2026-140097) :  ![starts](https://img.shields.io/github/stars/radvansec/CVE-2026-140097.svg) ![forks](https://img.shields.io/github/forks/radvansec/CVE-2026-140097.svg)
- [https://github.com/achrafzaryouh/CVE-2026-140097](https://github.com/achrafzaryouh/CVE-2026-140097) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-140097.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-140097.svg)


## CVE-2026-137827
Users are recommended to upgrade to version 2.4.72, which fixes this issue.

- [https://github.com/dexteon/CVE-2026-137827-poc](https://github.com/dexteon/CVE-2026-137827-poc) :  ![starts](https://img.shields.io/github/stars/dexteon/CVE-2026-137827-poc.svg) ![forks](https://img.shields.io/github/forks/dexteon/CVE-2026-137827-poc.svg)
- [https://github.com/dexteon/cve-2026-137827-apache-http2-poc](https://github.com/dexteon/cve-2026-137827-apache-http2-poc) :  ![starts](https://img.shields.io/github/stars/dexteon/cve-2026-137827-apache-http2-poc.svg) ![forks](https://img.shields.io/github/forks/dexteon/cve-2026-137827-apache-http2-poc.svg)


## CVE-2026-136270
The attacker must have access to influence the environment on the target system to exploit this, and must also have access to execute standard setuid programs on that system.

- [https://github.com/dexteon/CVE-2026-136270-poc](https://github.com/dexteon/CVE-2026-136270-poc) :  ![starts](https://img.shields.io/github/stars/dexteon/CVE-2026-136270-poc.svg) ![forks](https://img.shields.io/github/forks/dexteon/CVE-2026-136270-poc.svg)


## CVE-2026-120506
 Out-of-bounds write in the compact serializer of orjson. In affected releases through 3.11.9 the flaw is in Formatter::end_array; in versions 3.12.0 and 3.13.0 it is in CompactFormatter::array_close. Affected versions include orjson 3.10.6 through 3.13.0 on all platforms, together with certain 3.8.x wheels published on PyPI: 3.8.4 through 3.8.9 on macOS and glibc-based Linux (manylinux), 3.8.4 through 3.8.6 on musl-based Linux (musllinux), and 3.8.4 and 3.8.6 on Windows. In versions 3.10.6 through 3.13.0 the buffer-capacity checks performed before writing each closing ] are implemented as debug_assert! calls, which are compiled out in release builds and provide no protection; the affected 3.8.x wheels omit the capacity check entirely. When nested JSON arrays are serialized, they can consume the pre-reserved buffer space, causing closing brackets to be written beyond the allocated buffer boundary and producing a heap buffer overflow.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-120201
 Jpom 2.10.0 through 2.11.12 contains an authentication bypass vulnerability that allows unauthenticated attackers to gain super-administrator access by injecting query conditions into the JPOM-USER-TOKEN header. Attackers can send a value like 'is not null', which Hutool's Condition parser treats as an operator, then execute commands through Jpom's script features.

- [https://github.com/Nxploited/CVE-2026-120201](https://github.com/Nxploited/CVE-2026-120201) :  ![starts](https://img.shields.io/github/stars/Nxploited/CVE-2026-120201.svg) ![forks](https://img.shields.io/github/forks/Nxploited/CVE-2026-120201.svg)


## CVE-2026-111182
Unfixed in upstream orjson as of 3.13.0. We are not aware of evidence of exploitation in the wild.

- [https://github.com/dexteon/cve-2026-111182-orjson-poc](https://github.com/dexteon/cve-2026-111182-orjson-poc) :  ![starts](https://img.shields.io/github/stars/dexteon/cve-2026-111182-orjson-poc.svg) ![forks](https://img.shields.io/github/forks/dexteon/cve-2026-111182-orjson-poc.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/funwithscience-org/iis-dec2026-checks](https://github.com/funwithscience-org/iis-dec2026-checks) :  ![starts](https://img.shields.io/github/stars/funwithscience-org/iis-dec2026-checks.svg) ![forks](https://img.shields.io/github/forks/funwithscience-org/iis-dec2026-checks.svg)
- [https://github.com/saiedatef/CVE-2026-142748-NemesIIS-Detections](https://github.com/saiedatef/CVE-2026-142748-NemesIIS-Detections) :  ![starts](https://img.shields.io/github/stars/saiedatef/CVE-2026-142748-NemesIIS-Detections.svg) ![forks](https://img.shields.io/github/forks/saiedatef/CVE-2026-142748-NemesIIS-Detections.svg)
- [https://github.com/GitJump/NemesIIS-Triage](https://github.com/GitJump/NemesIIS-Triage) :  ![starts](https://img.shields.io/github/stars/GitJump/NemesIIS-Triage.svg) ![forks](https://img.shields.io/github/forks/GitJump/NemesIIS-Triage.svg)


## CVE-2026-99490
   the latter remains a pre-existing issue).

- [https://github.com/fvhfn-ai/CVE-2026-99490-credload-route](https://github.com/fvhfn-ai/CVE-2026-99490-credload-route) :  ![starts](https://img.shields.io/github/stars/fvhfn-ai/CVE-2026-99490-credload-route.svg) ![forks](https://img.shields.io/github/forks/fvhfn-ai/CVE-2026-99490-credload-route.svg)


## CVE-2026-98432
will be addressed in a separate patch.

- [https://github.com/wzjwzjsd/cve-2026-98432-tcp-uaf](https://github.com/wzjwzjsd/cve-2026-98432-tcp-uaf) :  ![starts](https://img.shields.io/github/stars/wzjwzjsd/cve-2026-98432-tcp-uaf.svg) ![forks](https://img.shields.io/github/forks/wzjwzjsd/cve-2026-98432-tcp-uaf.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/Sehan64/TimerRoot-EN](https://github.com/Sehan64/TimerRoot-EN) :  ![starts](https://img.shields.io/github/stars/Sehan64/TimerRoot-EN.svg) ![forks](https://img.shields.io/github/forks/Sehan64/TimerRoot-EN.svg)
- [https://github.com/chipupelasmolokom9-ops/honor-temp-root](https://github.com/chipupelasmolokom9-ops/honor-temp-root) :  ![starts](https://img.shields.io/github/stars/chipupelasmolokom9-ops/honor-temp-root.svg) ![forks](https://img.shields.io/github/forks/chipupelasmolokom9-ops/honor-temp-root.svg)


## CVE-2026-96785
 MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the mobile number login flow does not verify the SMS verification code when two-factor authentication is disabled with LOGIN_MFA_ENABLED=false. The SMS code check for mobile login is placed behind the global two-factor authentication switch, so when the switch is off, a /sign/login/signin request with authType set to mobile, a mobile number, and any otpCaptcha value still looks up the user by the submitted mobile number and creates a login session. An unauthenticated attacker who obtains public login state from /sign/login/get and knows a victim's mobile number can log in as that user without the password or the correct SMS code, including as an administrator, and can then change MaxKey configuration and affect downstream systems integrated with MaxKey. Deployments that keep two-factor authentication enabled, which is the default, are not affected. This issue is fixed in version 4.2.0.

- [https://github.com/foxcornlab/maxkey-scanner](https://github.com/foxcornlab/maxkey-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/maxkey-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/maxkey-scanner.svg)


## CVE-2026-96784
 MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the passkey registration interface, which is enabled by default, does not verify that the requester is logged in or is the owner of the target account. The registration start request accepts userId, username, and displayName from the request and generates a registration challenge from those values, and the registration finish request again accepts userId from the request and saves the submitted passkey under that user without binding the challenge to a logged-in session. An unauthenticated attacker who knows a target user ID can register an attacker-controlled passkey to that account and then log in with the passkey as the target user. Because the administrator account has user ID 1 in the official default initialization data, a deployment that keeps the default data and has not reached the passkey count limit allows pre-authentication takeover of the administrator account, which grants control over MaxKey users, applications, and authentication configuration and can affect integrated downstream systems. This issue is fixed in version 4.2.0.

- [https://github.com/foxcornlab/maxkey-scanner](https://github.com/foxcornlab/maxkey-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/maxkey-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/maxkey-scanner.svg)


## CVE-2026-96783
 MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. In 4.1.12 and earlier, the official MaxKey images ship a fixed loginjwkkeystore.jwks key store that contains the full default maxkey_rsa RSA private key rather than only the public key, and the key is not regenerated during deployment. The /sign/login/jwt endpoint verifies externally supplied JWTs with this built-in key, so an unauthenticated attacker who extracts the private key from the image can sign a JWT offline with the sub claim set to any existing and enabled username, such as admin, and obtain that user's session, ticket, and privileges. The same private key also signs some default application credentials, and the public JWKS published for the default application matches it. An attacker who impersonates an administrator can read and modify protected users, applications, and authentication configuration and can affect downstream systems integrated with MaxKey. No fixed version is available as of this review.

- [https://github.com/foxcornlab/maxkey-scanner](https://github.com/foxcornlab/maxkey-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/maxkey-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/maxkey-scanner.svg)


## CVE-2026-96782
 MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the user management endpoints of the MaxKey management API check only that the caller is an administrator and do not verify that the target user belongs to the caller's tenant. While the user list endpoint filters by the current tenant, GET /maxkey-mgt-api/users/getByUsername/{username} returns another tenant user's ID, tenant ownership, account status, and authentication method, and PUT /maxkey-mgt-api/users/updateAuthnType and GET /maxkey-mgt-api/users/updateStatus accept that user ID without a tenant ownership check. An administrator of one tenant who knows a username in another tenant can therefore read that user's account security state, change the user's login authentication method to force an unexpected second-factor flow, and set the account to inactive so that the user can no longer log in. The issue does not allow direct impersonation of the victim user. This issue is fixed in version 4.2.0.

- [https://github.com/foxcornlab/maxkey-scanner](https://github.com/foxcornlab/maxkey-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/maxkey-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/maxkey-scanner.svg)


## CVE-2026-96781
 MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the OpenAPI password change endpoint POST /maxkey-open/api/idm/Users/changePassword only verifies that the caller presents valid OpenAPI credentials and does not check whether those credentials are authorized to manage the target user. The endpoint accepts username and password parameters, looks up the user by username, and changes that user's password without restricting the change to accounts belonging to the calling application, the current tenant, or another allowed scope. An attacker holding valid OpenAPI credentials, such as the OAuth client credentials included in the official initialization data, can set an attacker-chosen password for any known username, including the built-in admin account, and then log in to the MaxKey management console and authentication service as that user. Takeover of an administrator account allows management of users, applications, and authentication configuration and can affect downstream systems integrated with MaxKey. This issue is fixed in version 4.2.0.

- [https://github.com/foxcornlab/maxkey-scanner](https://github.com/foxcornlab/maxkey-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/maxkey-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/maxkey-scanner.svg)


## CVE-2026-94182
 A weak authentication vulnerability exists in PaperCut NG/MF’s XML-RPC system. Under some circumstances an attacker can obtain a valid token which may then be used to abuse restricted functionality.

- [https://github.com/safebyte-sbc/papercut-cve-2026-94182](https://github.com/safebyte-sbc/papercut-cve-2026-94182) :  ![starts](https://img.shields.io/github/stars/safebyte-sbc/papercut-cve-2026-94182.svg) ![forks](https://img.shields.io/github/forks/safebyte-sbc/papercut-cve-2026-94182.svg)


## CVE-2026-92574
Exploitation requires permission to create a pod from a malicious checkpoint image and checkpoint restore functionality to be available.

- [https://github.com/TeamN4C/SG-2026-0043](https://github.com/TeamN4C/SG-2026-0043) :  ![starts](https://img.shields.io/github/stars/TeamN4C/SG-2026-0043.svg) ![forks](https://img.shields.io/github/forks/TeamN4C/SG-2026-0043.svg)


## CVE-2026-77476
 MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the CAS service tickets that MaxKey issues are not bound to the application service URL for which they were issued. MaxKey checks whether a user is authorized for the target CAS application when it issues a service ticket, but the CAS 1.0, CAS 2.0, and CAS 3.0 ticket validation endpoints only check that the ticket exists and has not been used, without comparing the service in the validation request with the service for which the ticket was issued. An authenticated user who is authorized for one CAS application can obtain a service ticket for that application and submit it in the validation flow of a different CAS application that the user is not authorized to access, which returns authentication success and logs the user in to the unauthorized application under the user's own identity. This bypasses the per-application access control that downstream applications rely on MaxKey to enforce, without requiring another user's password or administrator privileges. This issue is fixed in version 4.2.0.

- [https://github.com/foxcornlab/maxkey-scanner](https://github.com/foxcornlab/maxkey-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/maxkey-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/maxkey-scanner.svg)


## CVE-2026-77475
 MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, several configuration endpoints in the MaxKey management API check only that the caller is an administrator and do not verify that the requested configuration belongs to the caller's tenant. Although the list endpoints filter results by the current tenant, the endpoints that get, update, or delete connectors, synchronizers, and third-party login providers by ID under /maxkey-mgt-api/config/connectors, /maxkey-mgt-api/config/synchronizers, and /maxkey-mgt-api/config/socialsprovider, together with the synchronizer mapping-list, mapping-delete, and synchr endpoints, operate on any record whose ID is supplied. An administrator of one tenant who knows or obtains another tenant's configuration ID can read that tenant's connector and synchronizer credentials and third-party login clientSecret values, change the configuration, for example to point a synchronizer at an attacker-controlled address or account, delete it, or trigger its synchronization. Some built-in configurations use default IDs that are easy to predict, while newly created configurations use long numeric IDs that an attacker must obtain from page requests, logs, export files, or error messages. This issue is fixed in version 4.2.0.

- [https://github.com/foxcornlab/maxkey-scanner](https://github.com/foxcornlab/maxkey-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/maxkey-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/maxkey-scanner.svg)


## CVE-2026-76466
Note: Cisco Expressway Series refers to Cisco Expressway Core (Expressway-C) devices and Cisco Expressway Edge (Expressway-E) devices.

- [https://github.com/muw1hid/CS50-CyberSecurity-Final_Project](https://github.com/muw1hid/CS50-CyberSecurity-Final_Project) :  ![starts](https://img.shields.io/github/stars/muw1hid/CS50-CyberSecurity-Final_Project.svg) ![forks](https://img.shields.io/github/forks/muw1hid/CS50-CyberSecurity-Final_Project.svg)


## CVE-2026-72002
 Homarr from 1.65.0 prior to 2.5.0 contains a cross-site request forgery vulnerability in the MCP OAuth authorization endpoint that allows unauthenticated attackers to obtain a persistent API key bound to a logged-in user. The GET /api/mcp/oauth/authorize handler issues an authorization code for any session cookie sent with the request, without a consent step or origin check, and dynamic client registration is unauthenticated. Attackers can register a client with their own redirect URI and lure a logged-in user to a page that navigates to the authorization endpoint, then exchange the returned code for an API key that carries the victim's full privileges, including administrative access when the victim is an administrator.

- [https://github.com/hashgraph-online/homarr-72002-mcp-oauth-csrf](https://github.com/hashgraph-online/homarr-72002-mcp-oauth-csrf) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/homarr-72002-mcp-oauth-csrf.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/homarr-72002-mcp-oauth-csrf.svg)


## CVE-2026-69414
 Microsoft is aware of an elevation of privilege in the Microsoft Malware Protection Engine in Microsoft Defender publicly referred to as &quot;ShieldBreak &quot;.

- [https://github.com/shanon00/defender-lpe-sigma](https://github.com/shanon00/defender-lpe-sigma) :  ![starts](https://img.shields.io/github/stars/shanon00/defender-lpe-sigma.svg) ![forks](https://img.shields.io/github/forks/shanon00/defender-lpe-sigma.svg)


## CVE-2026-61547
 rabbitmq-c is a C-language AMQP client library for RabbitMQ. Prior to version 0.17.0, a heap buffer overflow exists in rabbitmq-c when the public amqp_send_frame() API is used to serialize an oversized AMQP_FRAME_BODY. The issue occurs because amqp_frame_to_bytes() copies frame.payload.body_fragment.len bytes into the connection outbound buffer without validating that the body fragment fits within the allocated frame buffer. An application that passes an oversized body frame to amqp_send_frame() can trigger a heap out-of-bounds write, resulting in process crash and memory corruption. This issue has been patched in version 0.17.0.

- [https://github.com/yousif-IQ/rabbitmq-c-research](https://github.com/yousif-IQ/rabbitmq-c-research) :  ![starts](https://img.shields.io/github/stars/yousif-IQ/rabbitmq-c-research.svg) ![forks](https://img.shields.io/github/forks/yousif-IQ/rabbitmq-c-research.svg)


## CVE-2026-50656
 Microsoft is aware of an elevation of privilege in the Microsoft Malware Protection Engine in Microsoft Defender publicly referred to as &quot;RoguePlanet &quot;.

- [https://github.com/shanon00/defender-lpe-sigma](https://github.com/shanon00/defender-lpe-sigma) :  ![starts](https://img.shields.io/github/stars/shanon00/defender-lpe-sigma.svg) ![forks](https://img.shields.io/github/forks/shanon00/defender-lpe-sigma.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/173808933/cve-2026-43499-419-poc](https://github.com/173808933/cve-2026-43499-419-poc) :  ![starts](https://img.shields.io/github/stars/173808933/cve-2026-43499-419-poc.svg) ![forks](https://img.shields.io/github/forks/173808933/cve-2026-43499-419-poc.svg)


## CVE-2026-42031
 CKAN is an open-source DMS (data management system) for powering data hubs and data portals. Prior to 2.10.10 and 2.11.5, a vulnerability in datastore_search_sql allowed attackers to inject SQL in order to gain access to private resources and PostgreSQL system information This vulnerability is fixed in 2.10.10 and 2.11.5.

- [https://github.com/atoz-chevara/atoz-nuclei-templates](https://github.com/atoz-chevara/atoz-nuclei-templates) :  ![starts](https://img.shields.io/github/stars/atoz-chevara/atoz-nuclei-templates.svg) ![forks](https://img.shields.io/github/forks/atoz-chevara/atoz-nuclei-templates.svg)


## CVE-2026-41680
 Marked is a markdown parser and compiler. From 18.0.0 to 18.0.1, a critical Denial of Service (DoS) vulnerability exists in marked. By providing a specific 3-byte input sequence a tab, a vertical tab, and a newline (\x09\x0b\n)—an unauthenticated attacker can trigger an infinite recursion loop during parsing. This leads to unbounded memory allocation, causing the host Node.js application to crash via Memory Exhaustion (OOM). This vulnerability is fixed in 18.0.2.

- [https://github.com/brixtonpham/marked-rs](https://github.com/brixtonpham/marked-rs) :  ![starts](https://img.shields.io/github/stars/brixtonpham/marked-rs.svg) ![forks](https://img.shields.io/github/forks/brixtonpham/marked-rs.svg)


## CVE-2026-28226
 Phishing Club is a phishing simulation and man-in-the-middle framework. Prior to version 1.30.2, an authenticated SQL injection vulnerability exists in the GetOrphaned recipient listing endpoint in versions prior to v1.30.2. The endpoint constructs a raw SQL query and concatenates the user-controlled sortBy value directly into the ORDER BY clause without allowlist validation. Because unknown values are silently passed through `RemapOrderBy()`, an authenticated attacker can inject SQL expressions into the `ORDER BY` clause. This issue was patched in v1.30.2 by validating the order-by column against an allowlist and clearing unknown mappings.

- [https://github.com/RaynLight/CVE-2026-28226](https://github.com/RaynLight/CVE-2026-28226) :  ![starts](https://img.shields.io/github/stars/RaynLight/CVE-2026-28226.svg) ![forks](https://img.shields.io/github/forks/RaynLight/CVE-2026-28226.svg)


## CVE-2026-24001
 jsdiff is a JavaScript text differencing implementation. Prior to versions 8.0.3, 5.2.2, 4.0.4, and 3.5.1, attempting to parse a patch whose filename headers contain the line break characters `\r`, `\u2028`, or `\u2029` can cause the `parsePatch` method to enter an infinite loop. It then consumes memory without limit until the process crashes due to running out of memory. Applications are therefore likely to be vulnerable to a denial-of-service attack if they call `parsePatch` with a user-provided patch as input. A large payload is not needed to trigger the vulnerability, so size limits on user input do not provide any protection. Furthermore, some applications may be vulnerable even when calling `parsePatch` on a patch generated by the application itself if the user is nonetheless able to control the filename headers (e.g. by directly providing the filenames of the files to be diffed). The `applyPatch` method is similarly affected if (and only if) called with a string representation of a patch as an argument, since under the hood it parses that string using `parsePatch`. Other methods of the library are unaffected. Finally, a second and lesser interdependent bug - a ReDOS - also exhibits when those same line break characters are present in a patch's *patch* header (also known as its "leading garbage"). A maliciously-crafted patch header of length *n* can take `parsePatch` O(*n*³) time to parse. Versions 8.0.3, 5.2.2, 4.0.4, and 3.5.1 contain a fix. As a workaround, do not attempt to parse patches that contain any of these characters: `\r`, `\u2028`, or `\u2029`.

- [https://github.com/brixtonpham/jsdiff-rs](https://github.com/brixtonpham/jsdiff-rs) :  ![starts](https://img.shields.io/github/stars/brixtonpham/jsdiff-rs.svg) ![forks](https://img.shields.io/github/forks/brixtonpham/jsdiff-rs.svg)


## CVE-2026-21155
 Out-of-bounds write in bootloader prior to SMR Nov-2026 Release 1 allows physical attackers to write out-of-bounds memory.

- [https://github.com/TouseefX/bnuuyloader-t815](https://github.com/TouseefX/bnuuyloader-t815) :  ![starts](https://img.shields.io/github/stars/TouseefX/bnuuyloader-t815.svg) ![forks](https://img.shields.io/github/forks/TouseefX/bnuuyloader-t815.svg)


## CVE-2026-15111
 Use after free in Views in Google Chrome prior to 150.0.7871.115 allowed a remote attacker who convinced a user to engage in specific UI gestures to potentially exploit heap corruption via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/Usama-Hanif131/CVE-2026-151114](https://github.com/Usama-Hanif131/CVE-2026-151114) :  ![starts](https://img.shields.io/github/stars/Usama-Hanif131/CVE-2026-151114.svg) ![forks](https://img.shields.io/github/forks/Usama-Hanif131/CVE-2026-151114.svg)


## CVE-2026-11699
 Use after free in Bluetooth in Google Chrome on Mac prior to 149.0.7827.103 allowed a remote attacker to potentially exploit heap corruption via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/M8seven/cve-2026-116991-meshcentral-upload-path-traversal](https://github.com/M8seven/cve-2026-116991-meshcentral-upload-path-traversal) :  ![starts](https://img.shields.io/github/stars/M8seven/cve-2026-116991-meshcentral-upload-path-traversal.svg) ![forks](https://img.shields.io/github/forks/M8seven/cve-2026-116991-meshcentral-upload-path-traversal.svg)


## CVE-2026-10700
 IBM Langflow OSS 1.0.0 through 1.8.4 contains multiple broken access control vulnerabilities in its file handling API that allow unauthorized access to user files.The /api/v1/files/images/{flow_id}/{file_name} endpoint does not enforce authentication or authorization checks, allowing unauthenticated remote attackers to retrieve image files associated with any flow by specifying a valid flow_id and file_name.Additionally, the /api/v1/files/download/{flow_id}/{file_name} endpoint requires authentication but fails to properly validate ownership of the requested resource. As a result, an authenticated user can access files belonging to other users by supplying arbitrary identifiers, leading to an authorization bypass (IDOR).Successful exploitation may result in unauthorized disclosure of sensitive data, including files stored in private flows. This issue breaks tenant isolation in multi-user deployments.

- [https://github.com/M8seven/cve-2026-107007-urbackup-restore-token-permissions](https://github.com/M8seven/cve-2026-107007-urbackup-restore-token-permissions) :  ![starts](https://img.shields.io/github/stars/M8seven/cve-2026-107007-urbackup-restore-token-permissions.svg) ![forks](https://img.shields.io/github/forks/M8seven/cve-2026-107007-urbackup-restore-token-permissions.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/Guzzy711/CVE-2026-142748](https://github.com/Guzzy711/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Guzzy711/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Guzzy711/CVE-2026-142748.svg)
- [https://github.com/kayabaguette/cve-2026-142748](https://github.com/kayabaguette/cve-2026-142748) :  ![starts](https://img.shields.io/github/stars/kayabaguette/cve-2026-142748.svg) ![forks](https://img.shields.io/github/forks/kayabaguette/cve-2026-142748.svg)
- [https://github.com/0xG10D/CVE-2026-142748](https://github.com/0xG10D/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/0xG10D/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/0xG10D/CVE-2026-142748.svg)
- [https://github.com/adhd-llama/Check-CVE-2026-142748](https://github.com/adhd-llama/Check-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/adhd-llama/Check-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/adhd-llama/Check-CVE-2026-142748.svg)
- [https://github.com/owais2003/iishell-CVE-2026-142748](https://github.com/owais2003/iishell-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/owais2003/iishell-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/owais2003/iishell-CVE-2026-142748.svg)
- [https://github.com/sardine-web/nemesiis-CVE-2026-142748](https://github.com/sardine-web/nemesiis-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/sardine-web/nemesiis-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/sardine-web/nemesiis-CVE-2026-142748.svg)
- [https://github.com/jbr1337/cve-2026-142748-Reverse-Shell](https://github.com/jbr1337/cve-2026-142748-Reverse-Shell) :  ![starts](https://img.shields.io/github/stars/jbr1337/cve-2026-142748-Reverse-Shell.svg) ![forks](https://img.shields.io/github/forks/jbr1337/cve-2026-142748-Reverse-Shell.svg)
- [https://github.com/fahimalshihab/NemesIIS-CVE-2026-142748-](https://github.com/fahimalshihab/NemesIIS-CVE-2026-142748-) :  ![starts](https://img.shields.io/github/stars/fahimalshihab/NemesIIS-CVE-2026-142748-.svg) ![forks](https://img.shields.io/github/forks/fahimalshihab/NemesIIS-CVE-2026-142748-.svg)
- [https://github.com/saiedatef/CVE-2026-142748-NemesIIS-Detections](https://github.com/saiedatef/CVE-2026-142748-NemesIIS-Detections) :  ![starts](https://img.shields.io/github/stars/saiedatef/CVE-2026-142748-NemesIIS-Detections.svg) ![forks](https://img.shields.io/github/forks/saiedatef/CVE-2026-142748-NemesIIS-Detections.svg)
- [https://github.com/socanalyst81-dotcom/NemesIIS-CVE-2026-142748---Detections-](https://github.com/socanalyst81-dotcom/NemesIIS-CVE-2026-142748---Detections-) :  ![starts](https://img.shields.io/github/stars/socanalyst81-dotcom/NemesIIS-CVE-2026-142748---Detections-.svg) ![forks](https://img.shields.io/github/forks/socanalyst81-dotcom/NemesIIS-CVE-2026-142748---Detections-.svg)


## CVE-2025-64714
 PrivateBin is an online pastebin where the server has zero knowledge of pasted data. Starting in version 1.7.7 and prior to version 2.0.3, an unauthenticated Local File Inclusion exists in the template-switching feature. If `templateselection` is enabled in the configuration, the server trusts the `template` cookie and includes the referenced PHP file. An attacker can read sensitive data or, if they manage to drop a PHP file elsewhere, gain remote code execution. The constructed path of the template file is checked for existence, then included. For PrivateBin project files this does not leak any secrets due to data files being created with PHP code that prevents execution, but if a configuration file without that line got created or the visitor figures out the relative path to a PHP script that directly performs an action without appropriate privilege checking, those might execute or leak information. The issue has been patched in version 2.0.3. As a workaround, set `templateselection = false` (which is the default) in `cfg/conf.php` or remove it entirely

- [https://github.com/sudoanthony/cve-2025-64714-privatebin-lfi](https://github.com/sudoanthony/cve-2025-64714-privatebin-lfi) :  ![starts](https://img.shields.io/github/stars/sudoanthony/cve-2025-64714-privatebin-lfi.svg) ![forks](https://img.shields.io/github/forks/sudoanthony/cve-2025-64714-privatebin-lfi.svg)


## CVE-2024-45622
 ASIS (aka Aplikasi Sistem Sekolah using CodeIgniter 3) 3.0.0 through 3.2.0 allows index.php username SQL injection for Authentication Bypass.

- [https://github.com/atoz-chevara/atoz-nuclei-templates](https://github.com/atoz-chevara/atoz-nuclei-templates) :  ![starts](https://img.shields.io/github/stars/atoz-chevara/atoz-nuclei-templates.svg) ![forks](https://img.shields.io/github/forks/atoz-chevara/atoz-nuclei-templates.svg)


## CVE-2024-27198
 In JetBrains TeamCity before 2023.11.4 authentication bypass allowing to perform admin actions was possible

- [https://github.com/ptd200110/SOC](https://github.com/ptd200110/SOC) :  ![starts](https://img.shields.io/github/stars/ptd200110/SOC.svg) ![forks](https://img.shields.io/github/forks/ptd200110/SOC.svg)


## CVE-2024-21626
 runc is a CLI tool for spawning and running containers on Linux according to the OCI specification. In runc 1.1.11 and earlier, due to an internal file descriptor leak, an attacker could cause a newly-spawned container process (from runc exec) to have a working directory in the host filesystem namespace, allowing for a container escape by giving access to the host filesystem ("attack 2"). The same attack could be used by a malicious image to allow a container process to gain access to the host filesystem through runc run ("attack 1"). Variants of attacks 1 and 2 could be also be used to overwrite semi-arbitrary host binaries, allowing for complete container escapes ("attack 3a" and "attack 3b"). runc 1.1.12 includes patches for this issue.

- [https://github.com/prasanna3072/cve-2024-21626-project](https://github.com/prasanna3072/cve-2024-21626-project) :  ![starts](https://img.shields.io/github/stars/prasanna3072/cve-2024-21626-project.svg) ![forks](https://img.shields.io/github/forks/prasanna3072/cve-2024-21626-project.svg)


## CVE-2023-32784
 In KeePass 2.x before 2.54, it is possible to recover the cleartext master password from a memory dump, even when a workspace is locked or no longer running. The memory dump can be a KeePass process dump, swap file (pagefile.sys), hibernation file (hiberfil.sys), or RAM dump of the entire system. The first character cannot be recovered. In 2.54, there is different API usage and/or random string insertion for mitigation.

- [https://github.com/exploitcartel/network-memory-forensics-keepass-writeup](https://github.com/exploitcartel/network-memory-forensics-keepass-writeup) :  ![starts](https://img.shields.io/github/stars/exploitcartel/network-memory-forensics-keepass-writeup.svg) ![forks](https://img.shields.io/github/forks/exploitcartel/network-memory-forensics-keepass-writeup.svg)


## CVE-2023-22622
 WordPress through 6.1.1 depends on unpredictable client visits to cause wp-cron.php execution and the resulting security updates, and the source code describes "the scenario where a site may not receive enough visits to execute scheduled tasks in a timely manner," but neither the installation guide nor the security guide mentions this default behavior, or alerts the user about security risks on installations with very few visits.

- [https://github.com/sa4d-adhd-WDNightmare/safe-wp-cron](https://github.com/sa4d-adhd-WDNightmare/safe-wp-cron) :  ![starts](https://img.shields.io/github/stars/sa4d-adhd-WDNightmare/safe-wp-cron.svg) ![forks](https://img.shields.io/github/forks/sa4d-adhd-WDNightmare/safe-wp-cron.svg)


## CVE-2023-3452
 The Canto plugin for WordPress is vulnerable to Remote File Inclusion in versions up to, and including, 3.0.4 via the 'wp_abspath' parameter. This allows unauthenticated attackers to include and execute arbitrary remote code on the server, provided that allow_url_include is enabled. Local File Inclusion is also possible, albeit less useful because it requires that the attacker be able to upload a malicious php file via FTP or some other means into a directory readable by the web server.

- [https://github.com/sudoanthony/cve-2023-3452-canto-poc](https://github.com/sudoanthony/cve-2023-3452-canto-poc) :  ![starts](https://img.shields.io/github/stars/sudoanthony/cve-2023-3452-canto-poc.svg) ![forks](https://img.shields.io/github/forks/sudoanthony/cve-2023-3452-canto-poc.svg)


## CVE-2022-36804
 Multiple API endpoints in Atlassian Bitbucket Server and Data Center 7.0.0 before version 7.6.17, from version 7.7.0 before version 7.17.10, from version 7.18.0 before version 7.21.4, from version 8.0.0 before version 8.0.3, from version 8.1.0 before version 8.1.3, and from version 8.2.0 before version 8.2.2, and from version 8.3.0 before 8.3.1 allows remote attackers with read permissions to a public or private Bitbucket repository to execute arbitrary code by sending a malicious HTTP request. This vulnerability was reported via our Bug Bounty Program by TheGrandPew.

- [https://github.com/DanielHallbro/CVE-2022-36804-Bitbucket-RCE-Analysis](https://github.com/DanielHallbro/CVE-2022-36804-Bitbucket-RCE-Analysis) :  ![starts](https://img.shields.io/github/stars/DanielHallbro/CVE-2022-36804-Bitbucket-RCE-Analysis.svg) ![forks](https://img.shields.io/github/forks/DanielHallbro/CVE-2022-36804-Bitbucket-RCE-Analysis.svg)


## CVE-2022-25664
 Information disclosure due to exposure of information while GPU reads the data in Snapdragon Auto, Snapdragon Compute, Snapdragon Connectivity, Snapdragon Consumer IOT, Snapdragon Industrial IOT, Snapdragon Mobile, Snapdragon Wearables

- [https://github.com/BaicaiD/Sharp_R3_SH_04L-Root](https://github.com/BaicaiD/Sharp_R3_SH_04L-Root) :  ![starts](https://img.shields.io/github/stars/BaicaiD/Sharp_R3_SH_04L-Root.svg) ![forks](https://img.shields.io/github/forks/BaicaiD/Sharp_R3_SH_04L-Root.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/Fa1c0n35/CVE-2021-41773](https://github.com/Fa1c0n35/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/Fa1c0n35/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/Fa1c0n35/CVE-2021-41773.svg)
- [https://github.com/skentagon/CVE-2021-41773](https://github.com/skentagon/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/skentagon/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/skentagon/CVE-2021-41773.svg)
- [https://github.com/LayarKacaSiber/CVE-2021-41773](https://github.com/LayarKacaSiber/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/LayarKacaSiber/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/LayarKacaSiber/CVE-2021-41773.svg)


## CVE-2020-1472
When the second phase of Windows updates become available in Q1 2021, customers will be notified via a revision to this security vulnerability. If you wish to be notified when these updates are released, we recommend that you register for the security notifications mailer to be alerted of content changes to this advisory. See Microsoft Technical Security Notifications.

- [https://github.com/F1cus2/-11.-Python-10-Fakhretdinov-D-HW10](https://github.com/F1cus2/-11.-Python-10-Fakhretdinov-D-HW10) :  ![starts](https://img.shields.io/github/stars/F1cus2/-11.-Python-10-Fakhretdinov-D-HW10.svg) ![forks](https://img.shields.io/github/forks/F1cus2/-11.-Python-10-Fakhretdinov-D-HW10.svg)


## CVE-2019-1732
 A vulnerability in the Remote Package Manager (RPM) subsystem of Cisco NX-OS Software could allow an authenticated, local attacker with administrator credentials to leverage a time-of-check, time-of-use (TOCTOU) race condition to corrupt local variables, which could lead to arbitrary command injection. The vulnerability is due to the lack of a proper locking mechanism on critical variables that need to stay static until used. An attacker could exploit this vulnerability by authenticating to an affected device and issuing a set of RPM-related CLI commands. A successful exploit could allow the attacker to perform arbitrary command injection. The attacker would need administrator credentials for the targeted device.

- [https://github.com/00xAuto/tagWND-CVE-2019-1732](https://github.com/00xAuto/tagWND-CVE-2019-1732) :  ![starts](https://img.shields.io/github/stars/00xAuto/tagWND-CVE-2019-1732.svg) ![forks](https://img.shields.io/github/forks/00xAuto/tagWND-CVE-2019-1732.svg)

