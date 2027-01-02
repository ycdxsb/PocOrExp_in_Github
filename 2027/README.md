## CVE-2027-26554
 PyScada through 0.8.3 contains a missing authorization vulnerability in form_read_all_task that allows authenticated low-privileged users to bypass group display permissions. Attackers can send POST requests to /form/read_all_task/ to queue DeviceReadTask entries against every configured SCADA/PLC device without read permission.

- [https://github.com/jennofrie/CVE-2027-26554](https://github.com/jennofrie/CVE-2027-26554) : ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2027-26554.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2027-26554.svg)

## CVE-2027-21409
 CyberPanel before 3.0.9 contains an OS command injection vulnerability in submitDomainCreation() that allows authenticated website owners to execute commands by injecting shell metacharacters. Attackers can submit crafted alias or openBasedir values to the submitDomainCreation endpoint during child-domain creation to run commands as root on the panel host.

- [https://github.com/ashrafzaryouh/CVE-2027-21409](https://github.com/ashrafzaryouh/CVE-2027-21409) : ![starts](https://img.shields.io/github/stars/ashrafzaryouh/CVE-2027-21409.svg) ![forks](https://img.shields.io/github/forks/ashrafzaryouh/CVE-2027-21409.svg)
