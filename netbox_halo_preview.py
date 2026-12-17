"""NetBox 4.5 Custom Script: limited Cisco Meraki -> Halo DEV create/update test.
Read-only preview by default. External Halo writes cannot be rolled back by NetBox.
"""
import requests
from django import forms
from extras.scripts import Script, StringVar, BooleanVar
from dcim.models import Device

BASE = 'https://lindabitsmdev.haloitsm.com'
CLIENT_ID = '1413e610-9a80-4d1f-899b-2bf4a1217752'
TENANT = 'LindabEuropedev'
ASSET_TYPE = 168
OWNER_ID = 50
OWNING_SERVICE = 31
SUPPORTED_BY_FIELD = 307
SUPPORTED_BY_TEAM = 4
FIELD_IDS = {'host name': 156, 'ip address': 29, 'netbox id': 161, 'last updated': 138}


def norm(value):
    return str(value or '').strip().casefold()


def as_int(value):
    num = float(value)
    if not num.is_integer():
        raise ValueError('Expected integer ID')
    return int(num)


def extract(payload, names):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for name in names:
            if isinstance(payload.get(name), list):
                return payload[name]
    return None


class MerakiHaloUpsertV8(Script):
    class Meta:
        name = 'Halo DEV - Meraki Extended Fields v10'
        description = 'Preview or synchronize first 10 Cisco Meraki devices with additional Halo fields.'
        commit_default = False

    api_secret = StringVar(label='Halo DEV API Secret', widget=forms.PasswordInput(render_value=False))
    apply_changes = BooleanVar(label='Create and update Halo DEV assets', default=False,
        description='Unchecked is preview only. External Halo writes are not affected by NetBox Commit.')

    def get(self, path, headers, params=None):
        response = requests.get(BASE + '/api/' + path, headers=headers, params=params, timeout=25)
        response.raise_for_status()
        return response.json()

    def resolve_site(self, device, sites):
        if not device.site:
            self.log_warning('{}: no NetBox site. SKIP.'.format(device.name))
            return None
        levels = [('Site', device.site.name, device.site.pk)]
        region = device.site.region
        visited = set()
        while region:
            if region.pk in visited:
                self.log_failure('{}: cyclic NetBox region hierarchy. SKIP.'.format(device.name))
                return None
            visited.add(region.pk)
            levels.append(('Region', region.name, region.pk))
            region = region.parent
        for kind, name, pk in levels:
            matches = [s for s in sites if isinstance(s, dict) and norm(s.get('name')) == norm(name)]
            self.log_info('{}: {} {} (NetBox ID {}) -> Halo matches {}'.format(
                device.name, kind, name, pk, [(s.get('name'), s.get('id')) for s in matches]))
            if len(matches) > 1:
                self.log_warning('{}: ambiguous Halo site at {}. SKIP.'.format(device.name, name))
                return None
            if len(matches) == 1:
                self.log_success('{}: Halo site {} (ID={})'.format(device.name, name, matches[0].get('id')))
                return matches[0]
        self.log_warning('{}: no matching Halo site in region ancestry. SKIP.'.format(device.name))
        return None

    def run(self, data, commit):
        devices = list(Device.objects.filter(
            device_type__manufacturer__name__iexact='Cisco Meraki').order_by('pk')[:10])
        if not devices:
            self.log_warning('No Cisco Meraki devices found.')
            return
        try:
            auth = requests.post(BASE + '/auth/token', params={'tenant': TENANT},
                data={'grant_type': 'client_credentials', 'client_id': CLIENT_ID,
                      'client_secret': data['api_secret'], 'scope': 'all'}, timeout=25)
            auth.raise_for_status()
            headers = {'Authorization': 'Bearer ' + auth.json()['access_token'], 'Accept': 'application/json'}
            # Confirm the relationship IDs against the manually configured reference asset.
            reference = self.get('Asset/100', headers, {'includedetails': 'true'})
            if (as_int(reference.get('owning_service', 0)) != OWNING_SERVICE or
                norm(reference.get('owning_service_name')) != 'infrastructure - networking' or
                as_int(reference.get('technical_owner_id', 0)) != OWNER_ID):
                self.log_failure('Reference asset 100 no longer has expected service and technical owner. No writes.')
                return
            support = [f for f in reference.get('customfields', [])
                       if isinstance(f, dict) and f.get('id') == SUPPORTED_BY_FIELD]
            if len(support) != 1 or as_int(support[0].get('value', 0)) != SUPPORTED_BY_TEAM:
                self.log_failure('Reference asset 100 Supported By mapping changed. No writes.')
                return
            self.log_success('Reference mappings verified: Service 31, Owner 50, Supported By field 307 -> Team 4.')
            site_payload = self.get('Site', headers, {'page_size': 1000})
            sites = extract(site_payload, ('sites', 'results'))
            if sites is None or (isinstance(site_payload, dict) and
                    site_payload.get('record_count', len(sites)) > len(sites)):
                self.log_failure('Halo site list incomplete or unrecognized. No writes.')
                return
            # Resolve new field IDs dynamically from the configured Halo asset type.
            type_info = self.get('AssetType/{}'.format(ASSET_TYPE), headers)
            additional_names = ('manufacturer', 'location', 'mac address', 'model',
                                'serial number', 'version number')
            additional_ids = {}
            for field in type_info.get('fields', []):
                if not isinstance(field, dict):
                    continue
                field_name = norm(field.get('field_name') or field.get('name'))
                raw_id = field.get('field_id') or field.get('id')
                if field_name in additional_names and raw_id is not None:
                    additional_ids[field_name] = as_int(raw_id)
            self.log_info('Additional Halo field IDs: {}'.format(additional_ids))
            if len(additional_ids) != len(additional_names):
                self.log_failure('Missing additional Halo asset fields: {}. No writes.'.format(
                    sorted(set(additional_names) - set(additional_ids))))
                return
            # Get full Halo test asset inventory and match on NetBox ID field, not mutable asset tag.
            inventory = self.get('Asset', headers, {'assettype_id': ASSET_TYPE,
                'includeassetfields': 'true', 'page_size': 1000})
            assets = extract(inventory, ('assets', 'results'))
            if assets is None or (isinstance(inventory, dict) and
                    inventory.get('record_count', len(assets)) > len(assets)):
                self.log_failure('Halo asset inventory incomplete or unrecognized. No writes.')
                return
            self.log_info('Halo test assets returned: {}'.format(len(assets)))
            created = updated = skipped = failed = 0
            for device in devices:
                site = self.resolve_site(device, sites)
                if site is None or site.get('id') is None:
                    skipped += 1
                    continue
                # Look for existing NetBox ID, including assets whose Asset Tag was changed.
                candidates = []
                for a in assets:
                    if not isinstance(a, dict):
                        continue
                    fields = a.get('fields') or []
                    if any(isinstance(f, dict) and f.get('id') == FIELD_IDS['netbox id']
                           and str(f.get('value', '')).strip() == str(device.pk) for f in fields):
                        candidates.append(a)
                if len(candidates) > 1:
                    self.log_failure('{}: duplicate NetBox ID in Halo. SKIP.'.format(device.name))
                    skipped += 1
                    continue
                existing = candidates[0] if candidates else None
                # Avoid colliding with another asset's tag.
                tag_collision = [a for a in assets if isinstance(a, dict)
                    and norm(a.get('inventory_number')) == norm(device.name)
                    and (not existing or a.get('id') != existing.get('id'))]
                if tag_collision:
                    self.log_failure('{}: Asset Tag already belongs to another Halo asset. SKIP.'.format(device.name))
                    skipped += 1
                    continue
                values = {'host name': device.name or '',
                          'ip address': str(device.primary_ip.address) if device.primary_ip else '',
                          'netbox id': str(device.pk),
                          'last updated': device.last_updated.isoformat() if device.last_updated else ''}
                # NetBox Asset Tag is intentionally used for Halo Mac Address as requested.
                # This is not necessarily an actual interface MAC address.
                custom = device.custom_field_data or {}
                # NetBox stores custom fields under their internal names, not display labels.
                # Accept e.g. firmware_version, FirmwareVersion, firmware-version.
                def normalized_key(key):
                    return ''.join(c for c in str(key).casefold() if c.isalnum())
                firmware_keys = [k for k in custom if normalized_key(k) == 'firmwareversion']
                firmware = custom.get(firmware_keys[0]) if len(firmware_keys) == 1 else None
                if len(firmware_keys) != 1:
                    self.log_warning('{}: Firmware Version field not uniquely resolved. Available custom field keys: {}'.format(
                        device.name, sorted(custom.keys())))
                elif firmware in (None, ''):
                    self.log_info('{}: Firmware Version field {} is empty.'.format(device.name, firmware_keys[0]))
                else:
                    self.log_info('{}: Firmware Version from {} = {}'.format(device.name, firmware_keys[0], firmware))
                extra_values = {
                    'manufacturer': device.device_type.manufacturer.name if device.device_type.manufacturer else '',
                    'location': device.site.name if device.site else '',
                    'mac address': device.asset_tag or '',
                    'model': device.device_type.model or '',
                    'serial number': device.serial or '',
                    'version number': str(firmware) if firmware is not None else '',
                }
                # Do not overwrite a populated Halo Version Number with an unresolved/empty value.
                if firmware in (None, ''):
                    extra_values.pop('version number')
                self.log_info('{} extra field values: {}'.format(device.name, extra_values))
                payload = {'assettype_id': ASSET_TYPE, 'site_id': as_int(site['id']),
                    'inventory_number': device.name,
                    'technical_owner_id': OWNER_ID, 'owning_service': OWNING_SERVICE,
                    'customfields': [{'id': SUPPORTED_BY_FIELD, 'value': SUPPORTED_BY_TEAM}],
                    'fields': ([{'id': FIELD_IDS[name], 'value': value}
                               for name, value in values.items()] +
                               [{'id': additional_ids[name], 'value': value}
                                for name, value in extra_values.items()])}
                if existing:
                    payload['id'] = as_int(existing['id'])
                operation = 'UPDATE' if existing else 'CREATE'
                self.log_info('{} {} | Halo ID={} | Tag={} | Site={} | Service=31 | Owner=50 | Support=4'.format(
                    operation, device.name, existing.get('id') if existing else '(new)',
                    device.name, site.get('name')))
                if not data['apply_changes']:
                    continue
                response = requests.post(BASE + '/api/Asset', headers=headers,
                                         json=[payload], timeout=25)
                if not response.ok:
                    failed += 1
                    self.log_failure('{} {} failed HTTP {}: {}'.format(
                        operation, device.name, response.status_code, response.text[:900]))
                    break
                if existing:
                    updated += 1
                else:
                    created += 1
                self.log_success('{} {} accepted (HTTP {}).'.format(operation, device.name, response.status_code))
            self.log_info('Summary: created={} updated={} site/duplicate skipped={} failed={}'.format(
                created, updated, skipped, failed))
            if not data['apply_changes']:
                self.log_success('Preview only: no Halo assets modified.')
        except (requests.RequestException, ValueError, TypeError, KeyError, AttributeError) as exc:
            self.log_failure('Stopped: {}. Inspect API response and configuration.'.format(type(exc).__name__))


script_order = (MerakiHaloUpsertV8,)
