---
id: "networking-oracle-listener"
domain: "networking"
title: "Database listener exposure: Oracle TNS listener as the worked example"
source_url: "https://docs.oracle.com/en/database/oracle/oracle-database/19/netrf/oracle-net-listener-parameters-in-listener-ora.html"
source_version: "Oracle Database 19c Net Services Reference (listener.ora, sqlnet.ora) / Oracle Security Alert CVE-2012-1675 / PostgreSQL current documentation"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-668", "CWE-306", "CWE-319", "CWE-284"]
owasp_ids: ["A02:2025", "A01:2025"]
asvs_chapters: ["V12", "V13"]
attack_ids: ["T1190", "T1046", "T1557", "T1210"]
related_ids: ["networking-dns-segmentation", "networking-tls-quic", "data-database-rls-least-privilege", "foundations-network-semantics"]
---
# Database listener exposure: Oracle TNS listener as the worked example

## Control objective

A database listener is the network front door of the data tier. When it is reachable from user networks or the internet, attackers can enumerate service names, guess credentials, exploit listener flaws before any login, and read sessions that are not encrypted. The cost is direct access to the most sensitive store. Inventory every listener (Oracle TNS on TCP 1521 by default, PostgreSQL 5432, MySQL 3306, SQL Server 1433), the addresses it binds, the networks that can reach it, its registration and administration settings, and whether sessions are encrypted.

## Architecture and review signals

- A listener bound to all interfaces (`HOST = 0.0.0.0` in `listener.ora`, `listen_addresses = '*'` in `postgresql.conf`, `bind-address = 0.0.0.0` in MySQL) with no host firewall or security group restricting sources.
- Security group or firewall rules that allow the database port from `0.0.0.0/0` or from whole office and workload ranges.
- Oracle: `VALID_NODE_CHECKING_REGISTRATION_<listener>` set to `off`, or `REGISTRATION_INVITED_NODES_<listener>` listing whole subnets. Remote service registration without restriction is the condition behind the TNS listener poisoning issue in Oracle Security Alert CVE-2012-1675.
- Oracle: `ADMIN_RESTRICTIONS_<listener>` not `on`, which permits runtime `SET` changes through `lsnrctl`, and no `TCP.VALIDNODE_CHECKING = yes` with `TCP.INVITED_NODES` in `sqlnet.ora`.
- Sessions in clear text: `SQLNET.ENCRYPTION_SERVER` left at the default `accepted` instead of `required`, no TCPS endpoint, or `pg_hba.conf` lines of type `host` where `hostssl` is intended.
- `pg_hba.conf` entries with address `0.0.0.0/0` or method `trust`.
- A banner or open port used as proof of patch level. Version and patch state need the vendor inventory.

## Defensive pattern

Place listeners on a data segment that accepts connections only from application servers and a bastion, and enforce this twice: at the network boundary and in the database's own access list. Bind to the specific service address. For Oracle, keep valid node checking for registration at its default `on` (local addresses only) or name the exact cluster members in `REGISTRATION_INVITED_NODES_<listener>`, restrict registration transport with `SECURE_REGISTER_<listener>` where the topology allows, set `ADMIN_RESTRICTIONS_<listener> = on`, and set `TCP.VALIDNODE_CHECKING = yes` with an explicit `TCP.INVITED_NODES` list. On Oracle RAC, check whether the cluster agent manages these parameters for the SCAN listener before editing them. Require encryption with TCPS or `SQLNET.ENCRYPTION_SERVER = required`. For PostgreSQL, use `hostssl` rules with `scram-sha-256` and narrow CIDR ranges. Apply vendor patches and confirm them from the patch inventory.

## Verification

In an owned environment, run `lsnrctl status` and `lsnrctl services` and compare each registered instance with the expected members. Read `listener.ora` and `sqlnet.ora` and confirm the parameters above. From a host outside the allowed list, attempt a TCP connection to the listener port and a client login; expect a network timeout or a refused connection, and a matching entry in the listener log. From an allowed host, capture a session and confirm no SQL text is visible. Repeat the checks after patching or failover, and confirm normal service registration still works.

## Primary references

- [Oracle Net Listener parameters in listener.ora, 19c](https://docs.oracle.com/en/database/oracle/oracle-database/19/netrf/oracle-net-listener-parameters-in-listener-ora.html)
- [Oracle, Parameters for the sqlnet.ora file, 19c](https://docs.oracle.com/en/database/oracle/oracle-database/19/netrf/parameters-for-the-sqlnet.ora.html)
- [Oracle Security Alert for CVE-2012-1675](https://www.oracle.com/security-alerts/alert-cve-2012-1675.html)
- [PostgreSQL, The pg_hba.conf file](https://www.postgresql.org/docs/current/auth-pg-hba-conf.html)
- [PostgreSQL, Connections and authentication settings](https://www.postgresql.org/docs/current/runtime-config-connection.html)
- [MITRE CWE-668](https://cwe.mitre.org/data/definitions/668.html)
