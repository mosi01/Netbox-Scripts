"""
Update Meraki WAN IP Data Script for NetBox

This script synchronizes Cisco Meraki MX WAN IP addresses and warm-spare
virtual IP addresses with NetBox.

For static uplinks, the configured Meraki CIDR is used.

For dynamic uplinks, the currently observed Meraki uplink IP is used with
a /32 prefix because the Meraki uplink-status response does not provide
the DHCP subnet mask.

The script:
- Fetches all Meraki organizations available to the API key.
- Fetches MX devices and networks from each organization.
- Fetches configured WAN1 and WAN2 uplink settings.
- Fetches current uplink status, IP, public IP, gateway, and DNS data.
- Fetches warm-spare VIP information.
- Looks up each MX in NetBox by serial number and manufacturer.
- Uses the NetBox site name in WAN and VIP descriptions.
- Uses the Meraki network name as a fallback when the NetBox site is missing.
- Logs the affected device, serial number, network ID, and Meraki network
  when a NetBox site assignment is missing.
- Creates WAN1 and WAN2 interfaces when missing.
- Creates virtual WAN1 VIP and WAN2 VIP interfaces when required.
- Removes outdated IPv4 addresses from managed WAN interfaces.
- Creates and assigns the current WAN or VIP address.
- Sets WAN1 as primary IPv4, or WAN1 VIP when a VIP exists.
- Supports NetBox dry-run behavior through the commit parameter.

Requirements:
- NetBox 4.6.4.
- NetBox must have a Manufacturer named "Cisco Meraki".
- Meraki MX devices must have matching serial numbers in NetBox.
- The script must be run with a valid Cisco Meraki API key.

Author: Simon Moller Ahlquist, Lindab Group
Date: 2026-12-04
"""

from ipaddress import ip_interface
from urllib.parse import quote

import requests

from extras.scripts import Script, StringVar
from dcim.models import Device, Interface, Manufacturer
from ipam.models import IPAddress


class UpdateMerakiWanIPData(Script):
    api_key = StringVar(
        label="Meraki API Key",
        description="Cisco Meraki Dashboard API key",
    )

    class Meta:
        name = "Update Meraki WAN IP Data"
        description = (
            "Synchronizes static and dynamic Meraki MX WAN addresses, "
            "public WAN information, and warm-spare VIPs with NetBox."
        )
        field_order = ["api_key"]

    base_url = "https://api.meraki.com/api/v1"
    request_timeout = 60

    def meraki_get(self, session, path, params=None):
        url = f"{self.base_url}{path}"

        response = session.get(
            url,
            params=params,
            timeout=self.request_timeout,
        )
        response.raise_for_status()

        return response.json()

    def meraki_get_paginated(self, session, path, params=None):
        url = f"{self.base_url}{path}"
        request_params = dict(params or {})
        request_params.setdefault("perPage", 1000)

        results = []

        while url:
            response = session.get(
                url,
                params=request_params,
                timeout=self.request_timeout,
            )
            response.raise_for_status()

            page = response.json()

            if not isinstance(page, list):
                return page

            results.extend(page)

            url = response.links.get("next", {}).get("url")
            request_params = None

        return results

    def normalize_cidr(self, value):
        if not value or not isinstance(value, str):
            return None

        value = value.strip()

        if not value:
            return None

        try:
            return str(ip_interface(value))
        except ValueError:
            return None

    def normalize_dynamic_ip(self, value):
        if not value:
            return None

        value = str(value).strip()

        if not value:
            return None

        if "/" in value:
            return self.normalize_cidr(value)

        return self.normalize_cidr(f"{value}/32")

    def get_ipv4_settings(self, uplink_data):
        if not isinstance(uplink_data, dict):
            return {}

        svis = uplink_data.get("svis") or {}
        ipv4 = svis.get("ipv4") or {}

        if not isinstance(ipv4, dict):
            return {}

        return ipv4

    def get_assignment_mode(self, uplink_data):
        assignment_mode = self.get_ipv4_settings(
            uplink_data
        ).get("assignmentMode")

        return str(assignment_mode or "").lower()

    def get_static_cidr(self, uplink_data):
        address = self.get_ipv4_settings(
            uplink_data
        ).get("address")

        return self.normalize_cidr(address)

    def build_vip_cidr(self, virtual_ip, wan_cidr):
        if not virtual_ip or not wan_cidr:
            return None

        try:
            prefix_length = ip_interface(
                wan_cidr
            ).network.prefixlen
        except ValueError:
            return None

        virtual_ip = str(virtual_ip).strip()

        if "/" in virtual_ip:
            return self.normalize_cidr(virtual_ip)

        return self.normalize_cidr(
            f"{virtual_ip}/{prefix_length}"
        )

    def get_virtual_ip(self, warm_spare, uplink_name):
        if not isinstance(warm_spare, dict):
            return None

        key = "virtualIp1" if uplink_name == "wan1" else "virtualIp2"
        value = warm_spare.get(key)

        if not value:
            return None

        return str(value).strip() or None

    def build_status_map(self, uplink_statuses):
        status_map = {}

        for device_status in uplink_statuses:
            serial = device_status.get("serial")

            if not serial:
                continue

            interfaces = {}

            for uplink in device_status.get("uplinks") or []:
                interface_name = str(
                    uplink.get("interface") or ""
                ).lower()

                if interface_name:
                    interfaces[interface_name] = uplink

            status_map[serial] = interfaces

        return status_map

    def build_network_map(self, meraki_networks):
        network_map = {}

        for network in meraki_networks:
            network_id = network.get("id")

            if not network_id:
                continue

            network_map[str(network_id)] = {
                "name": network.get("name") or "Unnamed Meraki network",
                "organization_id": network.get("organizationId"),
                "product_types": network.get("productTypes") or [],
                "time_zone": network.get("timeZone"),
                "url": network.get("url"),
            }

        return network_map

    def get_site_description(
        self,
        device,
        serial,
        meraki_name,
        network_id,
        network_map,
    ):
        if device.site:
            site_name = str(device.site.name).strip()

            self.log_info(
                f"Using NetBox site '{site_name}' for device "
                f"'{device.name}' (serial '{serial}')."
            )

            return site_name, False

        network_details = network_map.get(
            str(network_id),
            {},
        ) if network_id else {}

        meraki_network_name = network_details.get("name")

        if meraki_network_name:
            self.log_warning(
                "NetBox site assignment missing: "
                f"device='{device.name}', "
                f"serial='{serial}', "
                f"Meraki device='{meraki_name}', "
                f"networkId='{network_id}', "
                f"Meraki site/network='{meraki_network_name}'. "
                "The Meraki site/network name will be used as the "
                "IP description fallback."
            )

            return meraki_network_name, True

        if network_id:
            self.log_warning(
                "NetBox site assignment missing and Meraki network "
                "could not be resolved: "
                f"device='{device.name}', "
                f"serial='{serial}', "
                f"Meraki device='{meraki_name}', "
                f"networkId='{network_id}'. "
                "The network ID was not found in the Meraki "
                "organization network list."
            )
        else:
            self.log_warning(
                "NetBox site assignment missing and the Meraki device "
                "has no network ID: "
                f"device='{device.name}', "
                f"serial='{serial}', "
                f"Meraki device='{meraki_name}'."
            )

        return "Unknown Site", True

    def get_device(self, serial, manufacturer):
        self.log_info(
            "NetBox device lookup: "
            f"serial='{serial}', "
            f"device_type__manufacturer_id={manufacturer.pk}, "
            f"device_type__manufacturer__name='{manufacturer.name}'"
        )

        return Device.objects.filter(
            serial=serial,
            device_type__manufacturer=manufacturer,
        ).first()

    def get_or_create_interface(
        self,
        device,
        name,
        interface_type,
        description,
        parent,
        commit,
    ):
        self.log_info(
            "NetBox interface lookup: "
            f"device_id={device.pk}, "
            f"device_name='{device.name}', "
            f"name__iexact='{name}'"
        )

        interface = Interface.objects.filter(
            device=device,
            name__iexact=name,
        ).first()

        if interface:
            changes = []

            if interface.description != description:
                changes.append(
                    f"description='{interface.description}' "
                    f"to '{description}'"
                )

            if parent and interface.parent_id != parent.pk:
                changes.append(
                    f"parent to '{parent.name}'"
                )

            if changes and commit:
                try:
                    interface.description = description

                    if parent:
                        interface.parent = parent

                    interface.full_clean()
                    interface.save()

                    self.log_success(
                        f"Updated interface '{interface.name}' on "
                        f"'{device.name}': {', '.join(changes)}."
                    )
                except Exception as error:
                    self.log_failure(
                        f"Failed to update interface '{interface.name}' "
                        f"on '{device.name}': {error}"
                    )

            elif changes:
                self.log_info(
                    f"Dry run: would update interface '{interface.name}' "
                    f"on '{device.name}': {', '.join(changes)}."
                )

            return interface

        if not commit:
            self.log_info(
                f"Dry run: would create interface '{name}' with type "
                f"'{interface_type}' on '{device.name}'."
            )
            return None

        try:
            interface = Interface(
                device=device,
                name=name,
                type=interface_type,
                description=description,
                enabled=True,
                parent=parent,
            )
            interface.full_clean()
            interface.save()

            self.log_success(
                f"Created interface '{name}' with type "
                f"'{interface_type}' on '{device.name}'."
            )

            return interface

        except Exception as error:
            self.log_failure(
                f"Failed to create interface '{name}' on "
                f"'{device.name}': {error}"
            )
            return None

    def clear_primary_reference(self, ip_address, commit):
        devices = Device.objects.filter(
            primary_ip4=ip_address
        )

        for device in devices:
            if not commit:
                self.log_info(
                    f"Dry run: would clear '{ip_address.address}' as "
                    f"primary IPv4 on '{device.name}'."
                )
                continue

            try:
                device.primary_ip4 = None
                device.full_clean()
                device.save()

                self.log_success(
                    f"Cleared '{ip_address.address}' as primary IPv4 "
                    f"on '{device.name}'."
                )

            except Exception as error:
                self.log_failure(
                    f"Failed to clear primary IPv4 on "
                    f"'{device.name}': {error}"
                )
                return False

        return True

    def remove_old_interface_ips(
        self,
        device,
        interface,
        desired_cidr,
        commit,
    ):
        if not interface:
            return True

        existing_ips = IPAddress.objects.filter(
            assigned_object_type__app_label="dcim",
            assigned_object_type__model="interface",
            assigned_object_id=interface.pk,
        )

        existing_ips = [
            ip for ip in existing_ips
            if ip.address and ip.address.version == 4
        ]

        success = True

        for existing_ip in existing_ips:
            if str(existing_ip.address) == desired_cidr:
                continue

            self.log_info(
                "NetBox old WAN IP lookup result: "
                f"device='{device.name}', "
                f"interface='{interface.name}', "
                f"address='{existing_ip.address}'"
            )

            if not self.clear_primary_reference(
                existing_ip,
                commit,
            ):
                success = False
                continue

            if not commit:
                self.log_info(
                    f"Dry run: would delete old IP address "
                    f"'{existing_ip.address}' from "
                    f"'{device.name}/{interface.name}'."
                )
                continue

            try:
                old_address = str(existing_ip.address)
                existing_ip.delete()

                self.log_success(
                    f"Deleted old IP address '{old_address}' from "
                    f"'{device.name}/{interface.name}'."
                )

            except Exception as error:
                success = False
                self.log_failure(
                    f"Failed to delete old IP address "
                    f"'{existing_ip.address}' from "
                    f"'{device.name}/{interface.name}': {error}"
                )

        return success

    def ensure_ip_address(
        self,
        device,
        interface,
        interface_name,
        cidr,
        role,
        description,
        commit,
    ):
        if not cidr:
            return None

        self.log_info(
            "NetBox IP address lookup: "
            f"address='{cidr}'"
        )

        existing_ip = IPAddress.objects.filter(
            address=cidr
        ).first()

        if existing_ip and existing_ip.assigned_object:
            if existing_ip.assigned_object != interface:
                self.log_failure(
                    f"IP address '{cidr}' already exists in NetBox and "
                    f"is assigned to another object: "
                    f"'{existing_ip.assigned_object}'. "
                    "The address was not moved."
                )
                return None

        if interface:
            self.remove_old_interface_ips(
                device=device,
                interface=interface,
                desired_cidr=cidr,
                commit=commit,
            )

        if existing_ip:
            changes = []

            if existing_ip.assigned_object != interface:
                changes.append(
                    f"assignment to '{device.name}/{interface_name}'"
                )

            if existing_ip.role != role:
                changes.append(
                    f"role from '{existing_ip.role or 'none'}' "
                    f"to '{role or 'none'}'"
                )

            if existing_ip.description != description:
                changes.append(
                    f"description from '{existing_ip.description}' "
                    f"to '{description}'"
                )

            if not changes:
                self.log_info(
                    f"IP address '{cidr}' is already assigned to "
                    f"'{device.name}/{interface_name}'."
                )
                return existing_ip

            if not commit:
                self.log_info(
                    f"Dry run: would update IP address '{cidr}': "
                    f"{', '.join(changes)}."
                )
                return existing_ip

            if not interface:
                self.log_failure(
                    f"Cannot assign '{cidr}' because interface "
                    f"'{interface_name}' does not exist."
                )
                return None

            try:
                existing_ip.assigned_object = interface
                existing_ip.role = role
                existing_ip.description = description
                existing_ip.full_clean()
                existing_ip.save()

                self.log_success(
                    f"Updated IP address '{cidr}' and assigned it to "
                    f"'{device.name}/{interface_name}'."
                )

                return existing_ip

            except Exception as error:
                self.log_failure(
                    f"Failed to update IP address '{cidr}': {error}"
                )
                return None

        if not commit:
            self.log_info(
                f"Dry run: would create IP address '{cidr}' and "
                f"assign it to '{device.name}/{interface_name}' "
                f"with description '{description}'."
            )
            return None

        if not interface:
            self.log_failure(
                f"Cannot create '{cidr}' because interface "
                f"'{interface_name}' does not exist."
            )
            return None

        try:
            ip_address = IPAddress(
                address=cidr,
                status="active",
                role=role,
                description=description,
                assigned_object=interface,
            )
            ip_address.full_clean()
            ip_address.save()

            self.log_success(
                f"Created IP address '{cidr}' and assigned it to "
                f"'{device.name}/{interface_name}' with description "
                f"'{description}'."
            )

            return ip_address

        except Exception as error:
            self.log_failure(
                f"Failed to create IP address '{cidr}' on "
                f"'{device.name}/{interface_name}': {error}"
            )
            return None

    def set_primary_ipv4(
        self,
        device,
        ip_address,
        cidr,
        source,
        commit,
    ):
        if not cidr:
            return

        if not ip_address:
            if not commit:
                self.log_info(
                    f"Dry run: would set '{cidr}' from '{source}' as "
                    f"primary IPv4 on '{device.name}'."
                )
            return

        if device.primary_ip4_id == ip_address.pk:
            self.log_info(
                f"'{cidr}' is already primary IPv4 on "
                f"'{device.name}'."
            )
            return

        old_primary = (
            str(device.primary_ip4.address)
            if device.primary_ip4
            else "none"
        )

        if not commit:
            self.log_info(
                f"Dry run: would change primary IPv4 on "
                f"'{device.name}' from '{old_primary}' to "
                f"'{cidr}' using '{source}'."
            )
            return

        try:
            device.primary_ip4 = ip_address
            device.full_clean()
            device.save()

            self.log_success(
                f"Changed primary IPv4 on '{device.name}' from "
                f"'{old_primary}' to '{cidr}' using '{source}'."
            )

        except Exception as error:
            self.log_failure(
                f"Failed to set '{cidr}' as primary IPv4 on "
                f"'{device.name}': {error}"
            )

    def get_uplink_settings(self, session, serial):
        encoded_serial = quote(str(serial), safe="")

        try:
            return self.meraki_get(
                session,
                f"/devices/{encoded_serial}/appliance/uplinks/settings",
            )
        except Exception as error:
            self.log_failure(
                f"Failed to fetch uplink settings for serial "
                f"'{serial}': {error}"
            )
            return {}

    def get_warm_spare(self, session, network_id):
        encoded_network_id = quote(str(network_id), safe="")

        try:
            return self.meraki_get(
                session,
                f"/networks/{encoded_network_id}/appliance/warmSpare",
            )
        except requests.HTTPError as error:
            if error.response.status_code in (400, 404):
                self.log_info(
                    f"No warm-spare configuration found for "
                    f"Meraki network '{network_id}'."
                )
                return {}

            self.log_failure(
                f"Failed to fetch warm-spare configuration for "
                f"network '{network_id}': {error}"
            )
            return {}

        except Exception as error:
            self.log_failure(
                f"Failed to fetch warm-spare configuration for "
                f"network '{network_id}': {error}"
            )
            return {}

    def determine_wan_cidr(
        self,
        device,
        uplink_name,
        uplink_settings,
        uplink_status,
    ):
        assignment_mode = self.get_assignment_mode(
            uplink_settings
        )
        static_cidr = self.get_static_cidr(
            uplink_settings
        )

        if static_cidr:
            self.log_info(
                f"Meraki {uplink_name.upper()} on '{device.name}' "
                f"is static. Using configured address "
                f"'{static_cidr}'."
            )
            return static_cidr, "static"

        observed_ip = uplink_status.get("ip")
        public_ip = uplink_status.get("publicIp")
        gateway = uplink_status.get("gateway")
        status = uplink_status.get("status")
        dns = uplink_status.get("dns") or []

        self.log_info(
            f"Meraki {uplink_name.upper()} status for "
            f"'{device.name}': assignment_mode="
            f"'{assignment_mode or 'unknown'}', "
            f"status='{status or 'unknown'}', "
            f"ip='{observed_ip or 'none'}', "
            f"public_ip='{public_ip or 'none'}', "
            f"gateway='{gateway or 'none'}', "
            f"dns='{dns}'."
        )

        dynamic_cidr = self.normalize_dynamic_ip(
            observed_ip
        )

        if dynamic_cidr:
            self.log_info(
                f"Using observed dynamic address '{dynamic_cidr}' "
                f"for '{device.name}/{uplink_name.upper()}'. "
                "A /32 prefix is used because the DHCP subnet mask "
                "is not included in the Meraki uplink-status data."
            )
            return dynamic_cidr, "dynamic"

        self.log_failure(
            f"No static or observed dynamic WAN IP was available for "
            f"'{device.name}/{uplink_name.upper()}'."
        )

        return None, assignment_mode or "unknown"

    def process_uplink(
        self,
        device,
        site_name,
        uplink_name,
        uplink_settings,
        uplink_status,
        virtual_ip,
        commit,
    ):
        wan_cidr, assignment_mode = self.determine_wan_cidr(
            device=device,
            uplink_name=uplink_name,
            uplink_settings=uplink_settings,
            uplink_status=uplink_status,
        )

        if not wan_cidr:
            return {
                "wan_ip": None,
                "wan_cidr": None,
                "vip_ip": None,
                "vip_cidr": None,
            }

        interface_name = uplink_name.upper()
        public_ip = uplink_status.get("publicIp")
        gateway = uplink_status.get("gateway")
        uplink_state = uplink_status.get("status")

        description = (
            f"{site_name} - Meraki {interface_name} "
            f"{assignment_mode} uplink"
        )

        if public_ip:
            description += f"; public IP {public_ip}"

        if gateway:
            description += f"; gateway {gateway}"

        if uplink_state:
            description += f"; status {uplink_state}"

        interface = self.get_or_create_interface(
            device=device,
            name=interface_name,
            interface_type="1000base-t",
            description=description,
            parent=None,
            commit=commit,
        )

        wan_ip = self.ensure_ip_address(
            device=device,
            interface=interface,
            interface_name=interface_name,
            cidr=wan_cidr,
            role=None,
            description=description,
            commit=commit,
        )

        vip_ip = None
        vip_cidr = None

        if virtual_ip:
            vip_cidr = self.build_vip_cidr(
                virtual_ip,
                wan_cidr,
            )

            if not vip_cidr:
                self.log_failure(
                    f"Invalid VIP '{virtual_ip}' for "
                    f"'{device.name}/{interface_name}'."
                )
            else:
                vip_interface_name = f"{interface_name} VIP"
                vip_description = (
                    f"{site_name} - Meraki {interface_name} "
                    "warm-spare VIP"
                )

                vip_interface = self.get_or_create_interface(
                    device=device,
                    name=vip_interface_name,
                    interface_type="virtual",
                    description=vip_description,
                    parent=interface,
                    commit=commit,
                )

                vip_ip = self.ensure_ip_address(
                    device=device,
                    interface=vip_interface,
                    interface_name=vip_interface_name,
                    cidr=vip_cidr,
                    role="vip",
                    description=vip_description,
                    commit=commit,
                )

        return {
            "wan_ip": wan_ip,
            "wan_cidr": wan_cidr,
            "vip_ip": vip_ip,
            "vip_cidr": vip_cidr,
        }

    def run(self, data, commit):
        session = requests.Session()
        session.headers.update(
            {
                "X-Cisco-Meraki-API-Key": data["api_key"],
                "Accept": "application/json",
            }
        )

        self.log_info(
            "NetBox manufacturer lookup: name='Cisco Meraki'"
        )

        manufacturer = Manufacturer.objects.filter(
            name="Cisco Meraki"
        ).first()

        if not manufacturer:
            self.log_failure(
                "Manufacturer 'Cisco Meraki' was not found. "
                "Lookup parameter: name='Cisco Meraki'."
            )
            return

        try:
            organizations = self.meraki_get(
                session,
                "/organizations",
            )
        except Exception as error:
            self.log_failure(
                f"Failed to fetch Meraki organizations: {error}"
            )
            return

        processed = 0
        skipped = 0
        missing_netbox_site = 0
        unresolved_meraki_network = 0

        for organization in organizations:
            organization_id = organization.get("id")
            organization_name = organization.get(
                "name",
                organization_id,
            )

            if not organization_id:
                self.log_warning(
                    "Skipping Meraki organization without an ID: "
                    f"name='{organization_name}'."
                )
                continue

            encoded_org_id = quote(
                str(organization_id),
                safe="",
            )

            try:
                meraki_devices = self.meraki_get_paginated(
                    session,
                    f"/organizations/{encoded_org_id}/devices",
                )

                meraki_networks = self.meraki_get_paginated(
                    session,
                    f"/organizations/{encoded_org_id}/networks",
                )

                uplink_statuses = self.meraki_get_paginated(
                    session,
                    (
                        f"/organizations/{encoded_org_id}"
                        "/appliance/uplink/statuses"
                    ),
                )
            except Exception as error:
                self.log_failure(
                    f"Failed to fetch data for organization "
                    f"'{organization_name}': {error}"
                )
                continue

            status_map = self.build_status_map(
                uplink_statuses
            )
            network_map = self.build_network_map(
                meraki_networks
            )

            self.log_info(
                f"Meraki organization '{organization_name}' returned "
                f"{len(meraki_networks)} network(s)."
            )

            mx_devices = [
                device
                for device in meraki_devices
                if str(
                    device.get("model", "")
                ).upper().startswith("MX")
            ]

            warm_spare_cache = {}

            for meraki_device in mx_devices:
                serial = meraki_device.get("serial")
                meraki_name = (
                    meraki_device.get("name")
                    or "Unnamed Meraki device"
                )
                network_id = meraki_device.get("networkId")
                model = meraki_device.get("model", "unknown")

                if not serial:
                    self.log_failure(
                        f"Skipping MX '{meraki_name}' because it "
                        "has no serial number."
                    )
                    skipped += 1
                    continue

                device = self.get_device(
                    serial,
                    manufacturer,
                )

                if not device:
                    self.log_failure(
                        f"Meraki MX '{meraki_name}', model '{model}', "
                        f"was not found in NetBox. Lookup parameters: "
                        f"serial='{serial}', "
                        f"device_type__manufacturer_id="
                        f"{manufacturer.pk}, "
                        f"device_type__manufacturer__name="
                        f"'{manufacturer.name}'. Device skipped."
                    )
                    skipped += 1
                    continue

                site_name, used_meraki_fallback = (
                    self.get_site_description(
                        device=device,
                        serial=serial,
                        meraki_name=meraki_name,
                        network_id=network_id,
                        network_map=network_map,
                    )
                )

                if used_meraki_fallback:
                    missing_netbox_site += 1

                    if site_name == "Unknown Site":
                        unresolved_meraki_network += 1

                settings = self.get_uplink_settings(
                    session,
                    serial,
                )

                settings_interfaces = (
                    settings.get("interfaces") or {}
                )
                status_interfaces = status_map.get(
                    serial,
                    {},
                )

                warm_spare = {}

                if network_id:
                    if network_id not in warm_spare_cache:
                        warm_spare_cache[network_id] = (
                            self.get_warm_spare(
                                session,
                                network_id,
                            )
                        )

                    warm_spare = warm_spare_cache[network_id]
                else:
                    self.log_info(
                        f"Warm-spare lookup skipped for device "
                        f"'{device.name}' (serial '{serial}') because "
                        "the Meraki device has no network ID."
                    )

                wan1 = self.process_uplink(
                    device=device,
                    site_name=site_name,
                    uplink_name="wan1",
                    uplink_settings=(
                        settings_interfaces.get("wan1") or {}
                    ),
                    uplink_status=(
                        status_interfaces.get("wan1") or {}
                    ),
                    virtual_ip=self.get_virtual_ip(
                        warm_spare,
                        "wan1",
                    ),
                    commit=commit,
                )

                self.process_uplink(
                    device=device,
                    site_name=site_name,
                    uplink_name="wan2",
                    uplink_settings=(
                        settings_interfaces.get("wan2") or {}
                    ),
                    uplink_status=(
                        status_interfaces.get("wan2") or {}
                    ),
                    virtual_ip=self.get_virtual_ip(
                        warm_spare,
                        "wan2",
                    ),
                    commit=commit,
                )

                if wan1["vip_cidr"]:
                    self.set_primary_ipv4(
                        device=device,
                        ip_address=wan1["vip_ip"],
                        cidr=wan1["vip_cidr"],
                        source="WAN1 VIP",
                        commit=commit,
                    )
                elif wan1["wan_cidr"]:
                    self.set_primary_ipv4(
                        device=device,
                        ip_address=wan1["wan_ip"],
                        cidr=wan1["wan_cidr"],
                        source="WAN1",
                        commit=commit,
                    )
                else:
                    self.log_info(
                        f"Primary IPv4 was not changed for "
                        f"'{device.name}' because no WAN1 address "
                        "was available."
                    )

                processed += 1

        mode = "commit" if commit else "dry-run"

        return (
            f"Meraki WAN synchronization completed in {mode} mode.\n"
            f"MX devices processed: {processed}\n"
            f"MX devices skipped: {skipped}\n"
            f"MX devices missing NetBox site: {missing_netbox_site}\n"
            f"MX devices with unresolved Meraki network: "
            f"{unresolved_meraki_network}"
        )
