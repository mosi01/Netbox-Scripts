"""NetBox 4.5 custom script: limited Cisco Meraki to Halo DEV test import."""
import requests
from django import forms
from extras.scripts import Script, StringVar, BooleanVar
from dcim.models import Device

BASE = 'https://lindabitsmdev.haloitsm.com'
CLIENT_ID = '1413e610-9a80-4d1f-899b-2bf4a1217752'
TENANT = 'LindabEuropedev'
TYPE_ID = 168


def rows(payload, names):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for name in names:
            if isinstance(payload.get(name), list):
                return payload[name]
    return None


class ImportMerakiToHaloDev(Script):
    class Meta:
        name = 'Halo DEV - Import 10 Cisco Meraki Devices'
        description = 'Import first ten Cisco Meraki devices with optional dynamic site mapping.'
        commit_default = False

    halo_client_secret = StringVar(
        label='Halo DEV Client Secret', widget=forms.PasswordInput(render_value=False))
    create_assets = BooleanVar(label='Create assets in Halo DEV', default=False)

    def run(self, data, commit):
        devices = list(Device.objects.filter(
            device_type__manufacturer__name__iexact='Cisco Meraki').order_by('pk')[:10])
        for d in devices:
            self.log_info('NetBox ID={} Host={} Site={} IP={}'.format(
                d.pk, d.name, d.site.name if d.site else '(none)',
                str(d.primary_ip.address) if d.primary_ip else '(none)'))
        if not data['create_assets']:
            self.log_success('Preview only. No Halo writes.')
            return
        try:
            auth = requests.post(BASE + '/auth/token', params={'tenant': TENANT},
                data={'grant_type': 'client_credentials', 'client_id': CLIENT_ID,
                      'client_secret': data['halo_client_secret'], 'scope': 'all'}, timeout=20)
            auth.raise_for_status()
            headers = {'Authorization': 'Bearer ' + auth.json()['access_token'],
                       'Accept': 'application/json'}
            meta = requests.get(BASE + '/api/AssetType/{}'.format(TYPE_ID),
                                headers=headers, timeout=20)
            meta.raise_for_status()
            mapping = {}
            for field in meta.json().get('fields', []):
                if not isinstance(field, dict):
                    continue
                name = str(field.get('name') or field.get('field_name') or '').strip().casefold()
                field_id = field.get('field_id') or field.get('id')
                if name in ('host name', 'ip address', 'last updated', 'netbox id') and field_id is not None:
                    numeric_id = float(field_id)
                    if not numeric_id.is_integer():
                        self.log_failure('Non-integer Halo field ID for {}'.format(name))
                        return
                    mapping[name] = int(numeric_id)
            self.log_info('Discovered field IDs: {}'.format(mapping))
            if len(mapping) != 4:
                self.log_failure('Cannot map all four Halo fields; no assets created.')
                return
            sites_response = requests.get(BASE + '/api/Site', headers=headers,
                                          params={'page_size': 1000}, timeout=20)
            sites_response.raise_for_status()
            sites = rows(sites_response.json(), ('sites', 'results'))
            if sites is None:
                self.log_warning('Halo site response unrecognized; omitting sites.')
                sites = []
            for device in devices:
                key = 'netbox-device-{}'.format(device.pk)
                existing = requests.get(BASE + '/api/Asset', headers=headers,
                    params={'search': key, 'assettype_id': TYPE_ID}, timeout=20)
                existing.raise_for_status()
                candidates = rows(existing.json(), ('assets', 'results'))
                if candidates is None:
                    self.log_failure('Cannot interpret asset lookup; stopping to prevent duplicates.')
                    return
                if any(isinstance(a, dict) and a.get('inventory_number') == key for a in candidates):
                    self.log_info('Existing asset {} skipped.'.format(key))
                    continue
                site_name = device.site.name if device.site else None
                matches = [s for s in sites if isinstance(s, dict) and site_name and
                           str(s.get('name', '')).strip().casefold() == site_name.strip().casefold()]
                if not site_name:
                    self.log_info('{}: no NetBox site; omitting Halo site.'.format(device.name))
                elif not matches:
                    self.log_warning('{}: no Halo site matching {}; omitting site.'.format(device.name, site_name))
                elif len(matches) > 1:
                    self.log_warning('{}: multiple Halo site matches for {}; omitting site.'.format(device.name, site_name))
                values = {'host name': device.name or '',
                          'ip address': str(device.primary_ip.address) if device.primary_ip else '',
                          'last updated': device.last_updated.isoformat() if device.last_updated else '',
                          'netbox id': str(device.pk)}
                asset = {'assettype_id': TYPE_ID, 'inventory_number': key,
                         'fields': [{'id': mapping[name], 'value': value}
                                    for name, value in values.items()]}
                if len(matches) == 1 and matches[0].get('id') is not None:
                    asset['site_id'] = matches[0]['id']
                response = requests.post(BASE + '/api/Asset', headers=headers,
                                         json=[asset], timeout=20)
                if not response.ok:
                    self.log_failure('Create {} failed HTTP {}: {}'.format(
                        key, response.status_code, response.text[:700]))
                    return
                self.log_success('Halo accepted create {} HTTP {}'.format(key, response.status_code))
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            self.log_failure('Stopped: {}'.format(type(exc).__name__))


script_order = (ImportMerakiToHaloDev,)
