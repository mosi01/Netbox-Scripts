"""
Update Meraki WAN IP Data Script for NetBox

This script synchronizes Cisco Meraki MX WAN IP addresses and warm-spare
virtual IP addresses with NetBox.

It performs the following actions:
- Fetches Cisco Meraki organizations available to the supplied API key.
- Fetches Meraki MX appliances from each organization.
- Fetches configured WAN uplink settings for each MX.
- Fetches warm-spare virtual IP information for each Meraki network.
- Looks up each MX in NetBox by serial number and Cisco Meraki manufacturer.
- Logs the exact NetBox lookup parameters used.
- Creates or updates WAN1 and WAN2 interfaces as required.
- Creates WAN1 VIP and WAN2 VIP virtual interfaces when virtual IPs exist.
- Creates IP address objects using the configured Meraki CIDR.
- Assigns each WAN address to the corresponding NetBox interface.
- Assigns virtual IPs to virtual interfaces.
- Sets WAN1 as the device primary IPv4 address.
- If a WAN1 VIP exists, the WAN1 VIP becomes the primary IPv4 address.
- Supports NetBox dry-run behavior through the commit parameter.
- Prevents an IP address assigned to another object from being moved silently.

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
            "Synchronizes configured Meraki MX WAN and warm-spare virtual "
            "IP addresses with NetBox."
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
            if isinstance(page, list):
                results.extend(page)
            else:
                return page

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

    def get_ipv4_svi(self, uplink_data):
        if not isinstance(uplink_data, dict):
            return {}

        svis = uplink_data.get("svis") or {}
        ipv4 = svis.get("ipv4") or {}

        if not isinstance(ipv4, dict):
            return {}

        return ipv4

    def get_uplink_cidr(self, uplink_data):
        ipv4 = self.get_ipv4_svi(uplink_data)
        address = ipv4.get("address")

        if not address:
            return None

        return self.normalize_cidr(address)

    def get_prefix_length(self, cidr):
        if not cidr:
            return None

        try:
            return ip_interface(cidr).network.prefixlen
        except ValueError:
            return None

    def build_cidr(self, address, prefix_length):
        if not address or prefix_length is None:
            return None

        address = str(address).strip()

        if "/" in address:
            return self.normalize_cidr(address)

        return self.normalize_cidr(f"{address}/{prefix_length}")

    def get_virtual_ip(self, warm_spare, interface_name):
        if not isinstance(warm_spare, dict):
            return None

        key = "virtualIp1" if interface_name == "wan1" else "virtualIp2"
        value = warm_spare.get(key)

        if isinstance(value, str):
            return value.strip() or None

        return None

    def get_interface(self, device, interface_name):
        self.log_info(
            "NetBox interface lookup: "
            f"device_id={device.pk}, device_name='{device.name}', "
            f"name__iexact='{interface_name}'"
        )

        return Interface.objects.filter(
            device=device,
            name__iexact=interface_name,
        ).first()

    def ensure_interface(
        self,
        device,
        interface_name,
        interface_type,
        description,
        commit,
    ):
        interface = self.get_interface(device, interface_name)

        if interface:
            self.log_info(
                f"Found NetBox interface '{interface.name}' on "
                f"device '{device.name}'."
            )
            return interface, False

        self.log_info(
            f"No interface matching '{interface_name}' was found on "
            f"device '{device.name}'."
        )

        if not commit:
            self.log_info(
                f"Dry run: would create interface '{interface_name}' "
                f"with type '{interface_type}' on '{device.name}'."
            )
            return None, True

        try:
            interface = Interface(
                device=device,
                name=interface_name,
                type=interface_type,
                description=description,
                enabled=True,
            )
            interface.full_clean()
            interface.save()

            self.log_success(
                f"Created interface '{interface_name}' with type "
                f"'{interface_type}' on '{device.name}'."
            )
            return interface, True

        except Exception as error:
            self.log_failure(
                f"Failed to create interface '{interface_name}' on "
                f"'{device.name}': {error}"
            )
            return None, False

    def get_ip_address(self, cidr):
        self.log_info(
            f"NetBox IP address lookup: address='{cidr}'"
        )

        return IPAddress.objects.filter(address=cidr).first()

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
        existing_ip = self.get_ip_address(cidr)

        if existing_ip:
            assigned_object = existing_ip.assigned_object

            if assigned_object == interface:
                changes = []

                if role and existing_ip.role != role:
                    changes.append(
                        f"role: {existing_ip.role or 'none'} -> {role}"
                    )

                if existing_ip.description != description:
                    changes.append(
                        f"description: '{existing_ip.description}' -> "
                        f"'{description}'"
                    )

                if changes:
                    if commit:
                        try:
                            existing_ip.role = role
                            existing_ip.description = description
                            existing_ip.full_clean()
                            existing_ip.save()

                            self.log_success(
                                f"Updated IP address '{cidr}' on "
                                f"'{device.name}/{interface_name}': "
                                + ", ".join(changes)
                            )
                        except Exception as error:
                            self.log_failure(
                                f"Failed to update IP address '{cidr}' on "
                                f"'{device.name}/{interface_name}': {error}"
                            )
                            return None
                    else:
                        self.log_info(
                            f"Dry run: would update IP address '{cidr}' on "
                            f"'{device.name}/{interface_name}': "
                            + ", ".join(changes)
                        )
                else:
                    self.log_info(
                        f"IP address '{cidr}' is already assigned to "
                        f"'{device.name}/{interface_name}'."
                    )

                return existing_ip

            if assigned_object is not None:
                self.log_failure(
                    f"IP address '{cidr}' already exists in NetBox and is "
                    f"assigned to another object: {assigned_object}. "
                    "The address was not moved."
                )
                return None

            if not interface:
                self.log_info(
                    f"Dry run: would assign existing unassigned IP address "
                    f"'{cidr}' to '{device.name}/{interface_name}'."
                )
                return existing_ip

            if not commit:
                self.log_info(
                    f"Dry run: would assign existing unassigned IP address "
                    f"'{cidr}' to '{device.name}/{interface_name}'."
                )
                return existing_ip

            try:
                existing_ip.assigned_object = interface
                existing_ip.role = role
                existing_ip.description = description
                existing_ip.full_clean()
                existing_ip.save()

                self.log_success(
                    f"Assigned existing IP address '{cidr}' to "
                    f"'{device.name}/{interface_name}'."
                )
                return existing_ip

            except Exception as error:
                self.log_failure(
                    f"Failed to assign existing IP address '{cidr}' to "
                    f"'{device.name}/{interface_name}': {error}"
                )
                return None

        if not interface:
            self.log_info(
                f"Dry run: would create IP address '{cidr}' and assign it "
                f"to '{device.name}/{interface_name}'."
            )
            return None

        if not commit:
            self.log_info(
                f"Dry run: would create IP address '{cidr}' and assign it "
                f"to '{device.name}/{interface_name}'."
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
                f"'{device.name}/{interface_name}'."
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
        source_name,
        commit,
    ):
        if not ip_address:
            if not commit:
                self.log_info(
                    f"Dry run: would set '{cidr}' from '{source_name}' as "
                    f"the primary IPv4 address of '{device.name}'."
                )
            return False

        if device.primary_ip4_id == ip_address.pk:
            self.log_info(
                f"IP address '{cidr}' is already the primary IPv4 "
                f"address of '{device.name}'."
            )
            return True

        old_primary = (
            str(device.primary_ip4.address)
            if device.primary_ip4
            else "none"
        )

        if not commit:
            self.log_info(
                f"Dry run: would change primary IPv4 on '{device.name}' "
                f"from '{old_primary}' to '{cidr}' using '{source_name}'."
            )
            return True

        try:
            device.primary_ip4 = ip_address
            device.full_clean()
            device.save()

            self.log_success(
                f"Changed primary IPv4 on '{device.name}' from "
                f"'{old_primary}' to '{cidr}' using '{source_name}'."
            )
            return True

        except Exception as error:
            self.log_failure(
                f"Failed to set '{cidr}' as primary IPv4 on "
                f"'{device.name}': {error}"
            )
            return False

    def get_warm_spare(self, session, network_id):
        encoded_network_id = quote(str(network_id), safe="")

        try:
            return self.meraki_get(
                session,
                f"/networks/{encoded_network_id}/appliance/warmSpare",
            )
        except requests.HTTPError as error:
            status_code = error.response.status_code

            if status_code in (400, 404):
                self.log_info(
                    f"No warm-spare configuration was returned for "
                    f"Meraki network '{network_id}'."
                )
                return {}

            self.log_failure(
                f"Failed to fetch warm-spare configuration for "
                f"Meraki network '{network_id}': {error}"
            )
            return {}

        except Exception as error:
            self.log_failure(
                f"Failed to fetch warm-spare configuration for "
                f"Meraki network '{network_id}': {error}"
            )
            return {}

    def get_uplink_settings(self, session, serial):
        encoded_serial = quote(str(serial), safe="")

        try:
            return self.meraki_get(
                session,
                f"/devices/{encoded_serial}/appliance/uplinks/settings",
            )
        except Exception as error:
            self.log_failure(
                f"Failed to fetch uplink settings for Meraki device "
                f"serial '{serial}': {error}"
            )
            return {}

    def process_uplink(
        self,
        device,
        uplink_name,
        uplink_data,
        virtual_ip,
        commit,
    ):
        wan_cidr = self.get_uplink_cidr(uplink_data)

        if not wan_cidr:
            assignment_mode = self.get_ipv4_svi(
                uplink_data
            ).get("assignmentMode")

            self.log_info(
                f"No configured static IPv4 CIDR was found for "
                f"'{device.name}/{uplink_name.upper()}'. "
                f"Meraki assignment mode: "
                f"'{assignment_mode or 'unknown'}'."
            )
            return {
                "wan_ip": None,
                "wan_cidr": None,
                "vip_ip": None,
                "vip_cidr": None,
            }

        physical_interface_name = uplink_name.upper()

        physical_interface, _ = self.ensure_interface(
            device=device,
            interface_name=physical_interface_name,
            interface_type="1000base-t",
            description=f"Meraki {physical_interface_name} uplink",
            commit=commit,
        )

        wan_ip = self.ensure_ip_address(
            device=device,
            interface=physical_interface,
            interface_name=physical_interface_name,
            cidr=wan_cidr,
            role=None,
            description=f"Meraki {physical_interface_name} WAN address",
            commit=commit,
        )

        vip_ip = None
        vip_cidr = None

        if virtual_ip:
            prefix_length = self.get_prefix_length(wan_cidr)
            vip_cidr = self.build_cidr(
                virtual_ip,
                prefix_length,
            )

            if not vip_cidr:
                self.log_failure(
                    f"Meraki returned invalid virtual IP '{virtual_ip}' "
                    f"for '{device.name}/{physical_interface_name}'."
                )
            else:
                virtual_interface_name = (
                    f"{physical_interface_name} VIP"
                )

                virtual_interface, _ = self.ensure_interface(
                    device=device,
                    interface_name=virtual_interface_name,
                    interface_type="virtual",
                    description=(
                        f"Meraki {physical_interface_name} "
                        "warm-spare virtual interface"
                    ),
                    commit=commit,
                )

                vip_ip = self.ensure_ip_address(
                    device=device,
                    interface=virtual_interface,
                    interface_name=virtual_interface_name,
                    cidr=vip_cidr,
                    role="vip",
                    description=(
                        f"Meraki {physical_interface_name} "
                        "warm-spare virtual IP"
                    ),
                    commit=commit,
                )

        return {
            "wan_ip": wan_ip,
            "wan_cidr": wan_cidr,
            "vip_ip": vip_ip,
            "vip_cidr": vip_cidr,
        }

    def run(self, data, commit):
        api_key = data["api_key"]

        session = requests.Session()
        session.headers.update(
            {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        )

        manufacturer_lookup = {
            "name": "Cisco Meraki",
        }

        self.log_info(
            "NetBox manufacturer lookup: "
            "name='Cisco Meraki'"
        )

        manufacturer = Manufacturer.objects.filter(
            **manufacturer_lookup
        ).first()

        if not manufacturer:
            self.log_failure(
                "Manufacturer 'Cisco Meraki' was not found in NetBox. "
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

        if not organizations:
            self.log_failure(
                "No Meraki organizations were returned for the API key."
            )
            return

        processed_devices = 0
        skipped_devices = 0
        processed_organizations = 0

        for organization in organizations:
            organization_id = organization.get("id")
            organization_name = organization.get("name", organization_id)

            if not organization_id:
                self.log_failure(
                    f"Skipping Meraki organization without an ID: "
                    f"{organization}"
                )
                continue

            processed_organizations += 1

            encoded_organization_id = quote(
                str(organization_id),
                safe="",
            )

            try:
                meraki_devices = self.meraki_get_paginated(
                    session,
                    (
                        f"/organizations/{encoded_organization_id}"
                        "/devices"
                    ),
                )
            except Exception as error:
                self.log_failure(
                    f"Failed to fetch devices for Meraki organization "
                    f"'{organization_name}' ({organization_id}): {error}"
                )
                continue

            mx_devices = [
                meraki_device
                for meraki_device in meraki_devices
                if str(
                    meraki_device.get("model", "")
                ).upper().startswith("MX")
            ]

            self.log_info(
                f"Meraki organization '{organization_name}' returned "
                f"{len(mx_devices)} MX device(s)."
            )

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
                        f"Skipping Meraki MX '{meraki_name}' because "
                        "it has no serial number."
                    )
                    skipped_devices += 1
                    continue

                self.log_info(
                    "NetBox device lookup: "
                    f"serial='{serial}', "
                    f"device_type__manufacturer_id={manufacturer.pk}, "
                    f"device_type__manufacturer__name="
                    f"'{manufacturer.name}'."
                )

                netbox_device = Device.objects.filter(
                    serial=serial,
                    device_type__manufacturer=manufacturer,
                ).first()

                if not netbox_device:
                    self.log_failure(
                        f"Meraki MX '{meraki_name}' model '{model}' was "
                        f"not found in NetBox. Lookup parameters: "
                        f"serial='{serial}', "
                        f"device_type__manufacturer_id="
                        f"{manufacturer.pk}, "
                        f"device_type__manufacturer__name="
                        f"'{manufacturer.name}'. Device skipped."
                    )
                    skipped_devices += 1
                    continue

                self.log_success(
                    f"Found NetBox device '{netbox_device.name}' using "
                    f"Meraki serial '{serial}'."
                )

                uplink_settings = self.get_uplink_settings(
                    session,
                    serial,
                )

                interfaces = uplink_settings.get("interfaces") or {}

                if not isinstance(interfaces, dict):
                    self.log_failure(
                        f"Unexpected uplink settings response for "
                        f"'{meraki_name}' ({serial})."
                    )
                    skipped_devices += 1
                    continue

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
                        f"Meraki MX '{meraki_name}' ({serial}) has no "
                        "network ID. Warm-spare lookup was skipped."
                    )

                wan1_result = self.process_uplink(
                    device=netbox_device,
                    uplink_name="wan1",
                    uplink_data=interfaces.get("wan1") or {},
                    virtual_ip=self.get_virtual_ip(
                        warm_spare,
                        "wan1",
                    ),
                    commit=commit,
                )

                self.process_uplink(
                    device=netbox_device,
                    uplink_name="wan2",
                    uplink_data=interfaces.get("wan2") or {},
                    virtual_ip=self.get_virtual_ip(
                        warm_spare,
                        "wan2",
                    ),
                    commit=commit,
                )

                if wan1_result["vip_cidr"]:
                    self.set_primary_ipv4(
                        device=netbox_device,
                        ip_address=wan1_result["vip_ip"],
                        cidr=wan1_result["vip_cidr"],
                        source_name="WAN1 VIP",
                        commit=commit,
                    )
                elif wan1_result["wan_cidr"]:
                    self.set_primary_ipv4(
                        device=netbox_device,
                        ip_address=wan1_result["wan_ip"],
                        cidr=wan1_result["wan_cidr"],
                        source_name="WAN1",
                        commit=commit,
                    )
                else:
                    self.log_info(
                        f"Primary IPv4 was not changed for "
                        f"'{netbox_device.name}' because no configured "
                        "WAN1 static IPv4 address was available."
                    )

                processed_devices += 1

        mode = "committed" if commit else "dry run"

        return (
            f"Meraki WAN IP synchronization completed in {mode} mode.\n"
            f"Organizations processed: {processed_organizations}\n"
            f"MX devices processed: {processed_devices}\n"
            f"MX devices skipped: {skipped_devices}"
        )
