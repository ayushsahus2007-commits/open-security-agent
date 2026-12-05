# Oracle Net and TNS Listener: inventory, remediation, and evidence

## Applicability of the historical advisory

Oracle advisory CVE-2012-1675 documents the issue often called TNS Listener Poisoning and the affected Oracle Database versions. Establish the installed edition, version, and patch level and compare them with the advisory. A listener banner or accessible port identifies a service exposure. Patch status and effective configuration require separate evidence.

## Evidence for defensive review

Ask the administrator for the patch inventory, service-registration policy, and listener inventory for each environment. Compare accepted registrations with expected cluster members and correlate changes with authorized maintenance. For Oracle RAC, identify whether the cluster agent manages the SCAN listener. The product documentation identifies the settings controlled by that agent.

## Remediation and retest

Apply Oracle's guidance for the installed edition and topology. Review listener registration restrictions and separate the administrative network where appropriate. Verify the patch inventory, active configuration, relevant logs, and normal service availability after the change.

## Primary sources

- [Oracle advisory CVE-2012-1675](https://www.oracle.com/security-alerts/alert-cve-2012-1675.html)
- [Oracle Net Listener parameters, 19c](https://docs.oracle.com/en/database/oracle/oracle-database/19/netrf/oracle-net-listener-parameters-in-listener-ora.html)

Origin in CyberSec 2.0.2: `networking-oracle-listener`. SHA-256 of the original body: `96b6e6b85e37be9604fc9790ce7efccf341bbe2ed36ece3a8732e679033abbce`.
