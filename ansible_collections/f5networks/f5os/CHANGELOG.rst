=============================
F5Networks.F5OS Release Notes
=============================

.. contents:: Topics

v1.24.0
=======

Minor Changes
-------------

- Replaced the deprecated ``ansible.module_utils._text`` imports with ``ansible.module_utils.common.text.converters`` for ansible-core 2.24 compatibility.
- Replaced the deprecated ``ansible.module_utils.common._collections_compat`` import with ``collections.abc`` for ansible-core 2.24 compatibility.
- Replaced the deprecated ``ansible.module_utils.six`` imports with Python standard library equivalents for ansible-core 2.24 compatibility.
- The ``module_utils`` IP address helper no longer imports ``validate_ip_address`` and ``validate_ip_v6_address`` from ``ansible.netcommon``. The collection now implements both validators itself.

Bugfixes
--------

- f5os httpapi plugin - Lazily determine platform type in get_platform_type if not already set.
- f5os_system_image_import - Fixes an issue where image signature verification failure is not recognized on F5OS v1.8.4.
- f5os_system_image_import - remote_password is now sent in image import requests (AUTOTOOL-5379).
- f5os_system_image_install - Handle transient connection errors, HTTP 502/503/504 responses, and empty responses during device reboot and service restart when polling image install status.
- f5os_system_image_install - Lazily detect platform type and probe install endpoints when checking installation status if platform is initially unset.
- f5os_user_password_change - when a user with the admin role changes the password of another account, including ``admin``, the module now uses the set-password API. Previously, any change to the ``admin`` account used the change-password API, even when the invoking user was not ``admin``.

v1.23.0
=======

Minor Changes
-------------

- f5os_appliance_mode - Added new module to enable or disable F5OS appliance mode on rSeries and VELOS partition devices.
- f5os_audit_log - new module to manage audit log configuration on F5OS devices (https://jira.f5net.com/browse/COREBIP-42596).
- f5os_auth - Improved auth_order handling when the authentication-method endpoint is unavailable or not configured. The module normalizes read/delete behavior for keypath-not-found/not-found responses and returns a clear actionable message for set/update operations.
- f5os_auth: Added password_policy configuration options for F5OS 2.0.0+: min_days (minimum days between password changes), remember (number of previous passwords to remember), and warn_age (days before expiration to warn users). These fields are version-gated and omitted on F5OS 1.8.3.
- f5os_auth_ldap - Added tls_ca_certificate parameter to configure LDAP TLS CA certificate and map it to the device tls_cacert setting.
- f5os_auth_ldap - Added user_object_class and group_object_class parameters (lists of strings) for F5OS 2.0.0 and later, mapping to the user-object-class and group-object-class LDAP attributes. Both parameters are silently omitted on older F5OS versions.
- f5os_banner - new module to manage login banner and Message of the Day (MoTD) on F5OS devices.
- f5os_client_cert_auth - Added new module to manage client certificate authentication settings on F5OS rSeries and VELOS partition devices, with support for enabling/disabling client cert auth and configuring trusted CA bundles.
- f5os_config_restore - Added new module to restore F5OS configuration from a backup file on rSeries and VELOS partition devices, with support for importing the backup file from a remote server prior to restore.
- f5os_device_info - Added new gather_subset options system-health, active-alerts, hardware-status, software-health, and audit-logs for collecting system health, active alerts, hardware component status, cluster/service health, and audit log configuration from F5OS devices.
- f5os_license - Added ``proxy_server`` parameter to support license activation through an HTTP proxy (F5OS-A 1.8.0+).
- f5os_login_policy - new module to manage login policy settings (admin-role-limit, restconf-max-session-limit, ssh-max-session-limit) on F5OS 2.0.0 and later.
- f5os_ntp_server - Added association_type, version, and port parameters for F5OS 2.0.0 and later, mapping to the association-type, version, and port NTP server config fields. All three parameters are silently omitted on older F5OS versions.
- f5os_portgroup - Added new module to manage port group mode configuration on rSeries platforms.
- f5os_proxy_server - Added new module to manage proxy server settings for licensing and iHealth uploads on F5OS rSeries and VELOS partition devices.
- f5os_proxy_server - Manages proxy settings through the diagnostics proxy RESTCONF endpoint used by supported F5OS releases.
- f5os_proxy_server - Prevents unsafe server/port-only updates when existing proxy credentials are configured but new credentials are omitted on replace-style APIs.
- f5os_system_health_info - Added new read-only module to collect system health information including hardware component status, platform components, and active alerts from F5OS rSeries and VELOS partition devices, with support for filtering by component type.
- f5os_tenant - add max_nodes parameter (int) to allow setting the maximum number of nodes a tenant may use; version-gated to F5OS 2.0.0 and later, silently omitted on older firmware.
- httpapi f5os - Added ``forward_proxy_headers`` option to include custom HTTP headers in API requests, useful for proxy environments that require additional headers for logging or authentication.

Bugfixes
--------

- f5os_auth_ldap - Fixed bind_password parameter being silently ignored. Added update_password parameter (always/on_create) to control bind password update behavior.

New Modules
-----------

- f5networks.f5os.f5os_appliance_mode - Manage F5OS appliance mode on rSeries and VELOS partition devices
- f5networks.f5os.f5os_audit_log - Manage audit logging on F5OS devices
- f5networks.f5os.f5os_banner - Manage login banner and Message of the Day (MoTD) on F5OS devices
- f5networks.f5os.f5os_client_cert_auth - Manage client certificate authentication on F5OS devices
- f5networks.f5os.f5os_config_restore - Restore F5OS configuration from a backup file
- f5networks.f5os.f5os_login_policy - Manage login policy settings on F5OS devices
- f5networks.f5os.f5os_portgroup - Manage port group configuration on F5 rSeries devices
- f5networks.f5os.f5os_proxy_server - Manage proxy server settings on F5OS devices
- f5networks.f5os.f5os_system_health_info - Collect system health information from F5OS devices

v1.22.0
=======

Minor Changes
-------------

- f5os_license - Added ``proxy_server`` parameter to support license activation through an HTTP proxy (F5OS-A 1.8.0+).

Bugfixes
--------

- f5os_auth_ldap - Fixed bind_password parameter being silently ignored. Added update_password parameter (always/on_create) to control bind password update behavior.

v1.21.0
=======

Major Changes
-------------

- f5os_facts - Added new module for collecting basic platform and version facts from F5OS devices.

Minor Changes
-------------

- f5os httpapi plugin - Added get_capabilities support and software version detection during login.

Bugfixes
--------

- f5os_device_info - Handle empty API errors for unsupported subsets when using gather_subset all.
- f5os_facts - Narrow exception handling for software version retrieval and emit warning instead of silently swallowing errors.
- f5os_system_image_install - Fixed install status URI and spurious polling on rSeries.
- f5os_system_image_install - Raise error for unsupported platform in install status check instead of silently returning None.
- f5os_system_image_install - Raise error when Velos Controller image version not found instead of looping until timeout.
- f5os_system_image_install - Restore error on server errors (4xx/5xx) in exists check instead of silently returning False.

New Modules
-----------

- f5networks.f5os.f5os_facts - Collect facts from F5OS devices

v1.20.0
=======

Major Changes
-------------

- f5os_auth_ldap - Added support for LDAP configuration management in F5OS.
- f5os_import_tls_cert_key - Added a new module to import TLS certificates and keys onto F5OS devices.

Minor Changes
-------------

- f5os_device_info - Added Allowed Ips, Rest config token and TLS information for F5OS devices.
- f5os_device_info - Added server-groups, users and fdb information collection for F5OS devices.
- fixed issues for ansible automation hub
- improved testing for f5os_user module

v1.19.0
=======

Major Changes
-------------

- f5os_device_info - Added Support for collecting QOS info on F5OS platfroms
- f5os_device_info - Added Support for collecting SNMP info on F5OS platfroms
- f5os_ha_active_controller - Added new module `f5os_ha_active_controller` to manage high availability active controller configuration on F5OS devices.
- f5os_tenant_wait - Added a background thread to check `/api/` to check on liveness.
- f5os_tenant_wait - The `sleep` parameter now only delays after a failed check, not before the first check.
- f5os_tenant_wait - Updated documentation and provided real-world playbook examples for usage and conditional task execution.

New Modules
-----------

- f5networks.f5os.velos_partition_ha_config - Managing high availability for the VELOS partition

v1.18.0
=======

Major Changes
-------------

- f5os_device_info - Collect inforation about partitions on velos controller
- f5os_device_info - Collect information about tenants on velos partititons
- f5os_tenant_console_enable - Enable tenant console user access
- f5os_user_password_change - Module to change the password of local user

v1.16.0
=======

Major Changes
-------------

- f5os_tenant - Made node paramter as required, and removed contrsaint on vCPU.
- removed unused packages from collections

Minor Changes
-------------

- rseries_management_interfaces - Added Management Interfaces Module for rSeries.
- velos_controller_management_interfaces - Added Management Interfaces Module for Velos Controller.
- velos_partition - Added configuration-volume, images-volume & shared-volume fields to Velos Partition Module.

New Modules
-----------

- f5networks.f5os.f5os_qos_mapping - Manage QoS Mappings on F5OS
- f5networks.f5os.rseries_management_interfaces - Manage DHCP, IPv4 and IPv6 on F5OS rSeries devices
- f5networks.f5os.velos_controller_management_interfaces - Manage DHCP, IPv4 and IPv6 on F5OS devices

v1.15.0
=======

Major Changes
-------------

- f5os_auth - Depreciated Server Groups and Servers.
- f5os_auth_server - Added new module f5os_auth_server to manage Server Groups and Servers.

Minor Changes
-------------

- f5os_fdb - Add support for f5os_fdb module
- f5os_interface - added support to update Enabled (Interface State), Description, and Forward Error Correction on f5os_interface.
- f5os_qos_traffic_priority - Add new module, f5os_qos_traffic_priority.

Bugfixes
--------

- f5os_lag - Issue Fixes - Remove all Vlans (Trunk Vlans, Native Vlans) from Lag.

New Modules
-----------

- f5networks.f5os.f5os_auth_server - Manage Auth Server Groups and Server inside it.
- f5networks.f5os.f5os_fdb - Manage Layer 2 forwarding database (FDB) entry in the system
- f5networks.f5os.f5os_qos_traffic_priority - Manage QoS Traffic Priorities on F5OS

v1.14.1
=======

v1.14.0
=======

Major Changes
-------------

- f5os_snmp - allowed module to work for VELOS system controllers, added IPv6 support, fixed issues for multiple SNMP targets, community and users.

Minor Changes
-------------

- f5os_ntp_server - added support to enable/disable NTP service and NTP Authentication
- f5os_stp_config - added support for mstp
- f5os_stp_config - added support for rstp

v1.13.0
=======

Minor Changes
-------------

- f5os_ntp_server - added a new parameter, prefer, iburst

Bugfixes
--------

- f5os_system_image_import - bug fixed for importing system image in versions less than 1.7

v1.12.0
=======

Minor Changes
-------------

- f5os_tenant - added a new parameter, virtual_disk_size, to set the virtual disk size of the tenant

Bugfixes
--------

- f5os_lag - fixed a bug that used to occur while adding trunk or native vlans

v1.11.0
=======

New Modules
-----------

- f5networks.f5os.f5os_primarykey - Manage F5OS Devices Primary-key Setting.
- f5networks.f5os.f5os_system_image_import - Manage F5OS System image import.
- f5networks.f5os.f5os_system_image_install - Manage F5OS system software installation.
- f5networks.f5os.f5os_tls_cert_key - Manage TLS certificate and key on F5OS devices.

v1.10.1
=======

v1.10.0
=======

Minor Changes
-------------

- f5os_lldp_config - doc changes and fixed issue - update/add interfaces

Bugfixes
--------

- f5os_ntp_server - Fixed a bug that was causing an idempotency issue.

New Modules
-----------

- f5networks.f5os.f5os_license - Manage F5OS license activation and deactivation.
- f5networks.f5os.f5os_system - Manage generic system settings

v1.9.0
======

Major Changes
-------------

- f5os_lldp_config - Added module to Enable/Disable LLDP config.
- f5os_stp_config - Added module to Enable/Disable STP config.

Minor Changes
-------------

- f5os_device_info - Added some validations in Parameters.

New Modules
-----------

- f5networks.f5os.f5os_snmp - Manage SNMP Communities, Users, and Targets using openAPI on F5OS based systems
- f5networks.f5os.f5os_user - Manage Users and roles on F5OS based systems

v1.8.0
======

Major Changes
-------------

- f5os_qkview.py - Added module to Generate QKview file.

New Modules
-----------

- f5networks.f5os.f5os_dns - Manage DNS on F5OS Devices
- f5networks.f5os.f5os_ntp_server - Manage NTP servers on F5OS based systems

v1.7.0
======

Minor Changes
-------------

- f5os_tenant_wait.py - added code to verify whether the tenant is reachable via the API

Bugfixes
--------

- f5os_tenant_wait - fixed a bug that resulted in the module going in infinite loop whenever the delay was more than 30 seconds

v1.6.0
======

Bugfixes
--------

- f5os_lag.py - fixed a bug related to creating lacp lag interface and added two new parameters, mode and interval

v1.5.0
======

Minor Changes
-------------

- client.py - added client property to return software version of the F5OS platform
- f5os.py - added code to fetch the software version of the F5OS platform
- teem.py - added a new field, f5SoftwareVersion to the teem data, and changed the field, F5OSPlatform to f5Platform

v1.4.0
======

Minor Changes
-------------

- f5os_device_info - add Link Aggregate Group information

Bugfixes
--------

- f5os_device_info - fixed issue with license information on F5OS 1.5.0 and above

v1.3.0
======

Minor Changes
-------------

- f5os.py - set the ROOT of url to /api/data if the port is 443
- f5os_config_backup.py - removed scp and sftp choices for protocol parameter until they are fully supported

v1.2.0
======

New Modules
-----------

- f5networks.f5os.f5os_config_backup - Manage F5OS config backups.

v1.1.1
======

Bugfixes
--------

- f5os.py - disabled checking for platform type when using the default credentials

v1.1.0
======

Minor Changes
-------------

- velos_partition_image - fixed invalid internal destination folder, changed progress check functions, added remote_host and remote_path as mandatory parameters for checking import status

v1.0.2
======

Bugfixes
--------

- f5os.py - fixed error parsing method to act on JSONDecoder errors
- f5os_device_info.py - fixed client instantiation in the module so send_teem calls are successful

v1.0.1
======

Minor Changes
-------------

- velos_partition - refactored ipv4_mgmt_address, ipv4_mgmt_gateway, ipv6_mgmt_address and ipv6_mgmt_gateway properties
- velos_partition - refactored mgmt-ip parameter parsing in update_on_device method

Bugfixes
--------

- f5os_device_info - removed legacy functions and corrected TEEM call placement
- f5os_interface - fixed invalid if statement in validate_vlan_ids function
- f5os_lag - fixed invalid if statement in validate_vlan_ids function
- velos_partition - fixed remove_slot_from_partition method throwing exception when slots parameter was none

v1.0.0
======

New Plugins
-----------

Httpapi
~~~~~~~

- f5networks.f5os.f5os - HttpApi Plugin for F5OS devices

New Modules
-----------

- f5networks.f5os.f5os_device_info - Collect information from F5OS devices
- f5networks.f5os.f5os_interface - Manage network interfaces on F5OS based systems
- f5networks.f5os.f5os_lag - Manage LAG interfaces on F5OS based systems
- f5networks.f5os.f5os_tenant - Manage F5OS tenants
- f5networks.f5os.f5os_tenant_image - Manage F5OS tenant images
- f5networks.f5os.f5os_tenant_wait - Wait for a F5OS tenant condition before continuing
- f5networks.f5os.f5os_vlan - Manage VLANs on F5OS based systems
- f5networks.f5os.velos_partition - Manage VELOS chassis partitions
- f5networks.f5os.velos_partition_change_password - Provides access to VELOS chassis partition user authentication methods
- f5networks.f5os.velos_partition_image - Manage VELOS chassis partition images
- f5networks.f5os.velos_partition_wait - Wait for a VELOS chassis partition to match a condition before continuing
