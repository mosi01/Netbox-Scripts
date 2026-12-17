"""NetBox 4.5 custom script: limited Cisco Meraki -> Halo DEV test import."""
import requests
from django import forms
from extras.scripts import Script, StringVar, BooleanVar
from dcim.models import Device

BASE = 'https://lindabitsmdev.haloitsm.com'
CLIENT_ID = '1413e610-9a80-4d1f-899b-2bf4a1217752'
TENANT = 'LindabEuropedev'
TYPE_ID = 168


def items(obj, keys):
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for key in keys:
            if isinstance(obj.get(key), list):
                return obj[key]
    return []


class ImportCiscoMerakiToHaloDev(Script):
    class Meta:
        name = 'Halo DEV - Import 10 Cisco Meraki Devices'
        description = 'Create up to 10 test assets in Halo DEV, with a preview option.'
        commit_default = False

    halo_client_secret = StringVar(label='Halo DEV Client Secret',
        widget=forms.PasswordInput(render_value=False))
    halo_site_id = StringVar(label='Halo Site ID',
        description='Numeric Halo site ID required for asset ownership; obtain from Halo DEV.',
        regex=r'^\d+$')
    send_to_halo = BooleanVar(label='Create assets in Halo DEV', default=False,
        description='Unchecked: preview only. Checked: sends external API writes; NetBox Commit does NOT roll these back.')

    def run(self, data, commit):
        devices = list(Device.objects.filter(
            device_type__manufacturer__name__iexact='Cisco Meraki'
        ).order_by('pk')[:10])
        for d in devices:
            self.log_info('Selected NetBox ID={} Host={} IP={}'.format(
                d.pk, d.name, str(d.primary_ip.address) if d.primary_ip else '(none)'))
        if not devices:
            self.log_warning('No Cisco Meraki devices found.')
            return
        if not data['send_to_halo']:
            self.log_success('Preview only: no Halo writes. Select Create assets in Halo DEV to import.')
            return
        secret = data['halo_client_secret']
        try:
            auth = requests.post(BASE + '/auth/token', params={'tenant': TENANT},
                data={'grant_type': 'client_credentials', 'client_id': CLIENT_ID,
                      'client_secret': secret, 'scope': 'all'}, timeout=20)
            auth.raise_for_status()
            token = auth.json()['access_token']
            headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/json'}
            meta = requests.get(BASE + '/api/AssetType/{}'.format(TYPE_ID),
                                headers=headers, timeout=20)
            meta.raise_for_status()
            fields = meta.json().get('fields', [])
            self.log_info('Halo asset type {} field metadata: {}'.format(TYPE_ID,
                [(f.get('id'), f.get('name'), f.get('field_id')) for f in fields if isinstance(f, dict)]))
            # Require an unambiguous mapping before external writes.
            field_ids = {}
            for f in fields:
                if not isinstance(f, dict):
                    continue
                name = str(f.get('name') or f.get('field_name') or '').strip().casefold()
                fid = f.get('field_id') or f.get('id')
                if name in ('host name', 'ip address', 'last updated', 'netbox id') and fid is not None:
                    field_ids[name] = fid
            if len(field_ids) != 4:
                self.log_failure('Not writing: could not safely resolve all 4 field IDs. Found: {}'.format(field_ids))
                return
            for d in devices:
                key = 'netbox-device-{}'.format(d.pk)
                # Search Halo before creating. Fail closed if response cannot be interpreted.
                found = requests.get(BASE + '/api/Asset', headers=headers,
                    params={'search': key, 'assettype_id': TYPE_ID, 'page_size': 100}, timeout=20)
                found.raise_for_status()
                matches = [a for a in items(found.json(), ('assets', 'results'))
                    if isinstance(a, dict) and a.get('inventory_number') == key]
                if matches:
                    self.log_info('Skipped {}: already exists in Halo (ID {}).'.format(key, matches[0].get('id')))
                    continue
                values = {'host name': d.name or '',
                          'ip address': str(d.primary_ip.address) if d.primary_ip else '',
                          'last updated': d.last_updated.isoformat() if d.last_updated else '',
                          'netbox id': str(d.pk)}
                body = [{'assettype_id': TYPE_ID, 'site_id': int(data['halo_site_id']),
                         'inventory_number': key,
                         'fields': [{'id': field_ids[name], 'value': value}
                                    for name, value in values.items()]}]
                created = requests.post(BASE + '/api/Asset', headers=headers,
                    json=body, timeout=20)
                if not created.ok:
                    self.log_failure('Create failed for {} (HTTP {}): {}'.format(
                        key, created.status_code, created.text[:350]))
                    break
                self.log_success('Halo accepted create for {} (HTTP {}).'.format(key, created.status_code))
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            self.log_failure('Stopped due to {}. Check Halo settings and connectivity.'.format(type(exc).__name__))

script_order = (ImportCiscoMerakiToHaloDev,)
