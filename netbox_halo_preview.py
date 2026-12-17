"""NetBox 4.5 custom script: inspect site matching, then import eligible Meraki devices to Halo DEV."""
import requests
from django import forms
from extras.scripts import Script, StringVar, BooleanVar
from dcim.models import Device

BASE = 'https://lindabitsmdev.haloitsm.com'
CLIENT_ID = '1413e610-9a80-4d1f-899b-2bf4a1217752'
TENANT = 'LindabEuropedev'
TYPE_ID = 168


def unpack(payload, keys):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in keys:
            if isinstance(payload.get(key), list):
                return payload[key]
    return None


class ImportMerakiToHaloDev(Script):
    class Meta:
        name = 'Halo DEV - Meraki Import with Site Match Logging'
        description = 'Show site names and IDs; only import devices with exactly one matching Halo site.'
        commit_default = False

    halo_client_secret = StringVar(label='Halo DEV Client Secret', widget=forms.PasswordInput(render_value=False))
    create_assets = BooleanVar(label='Create assets in Halo DEV', default=False)

    def run(self, data, commit):
        devices = list(Device.objects.filter(device_type__manufacturer__name__iexact='Cisco Meraki').order_by('pk')[:10])
        for d in devices:
            self.log_info('NetBox device ID={} Host={} Site={} (ID={}) IP={}'.format(
                d.pk, d.name, d.site.name if d.site else '(none)',
                d.site_id or '(none)', str(d.primary_ip.address) if d.primary_ip else '(none)'))
        try:
            token_response = requests.post(BASE + '/auth/token', params={'tenant': TENANT},
                data={'grant_type': 'client_credentials', 'client_id': CLIENT_ID,
                      'client_secret': data['halo_client_secret'], 'scope': 'all'}, timeout=20)
            token_response.raise_for_status()
            headers = {'Authorization': 'Bearer ' + token_response.json()['access_token'],
                       'Accept': 'application/json'}
            site_response = requests.get(BASE + '/api/Site', headers=headers,
                                         params={'page_size': 1000}, timeout=20)
            site_response.raise_for_status()
            sites = unpack(site_response.json(), ('sites', 'results'))
            if sites is None:
                self.log_failure('Halo site response format not recognized; no assets created.')
                return
            self.log_info('Halo site records returned: {}'.format(len(sites)))
            for site in sites:
                if isinstance(site, dict):
                    self.log_info('Halo Site: {} | ID={} | Client ID={}'.format(
                        site.get('name'), site.get('id'), site.get('client_id')))
            eligible = []
            skipped = 0
            for device in devices:
                source = device.site.name if device.site else None
                matches = [s for s in sites if isinstance(s, dict) and source and
                           str(s.get('name', '')).strip().casefold() == source.strip().casefold()]
                if not source:
                    self.log_warning('NO MATCH: {} (NetBox ID={}): no NetBox site. SKIP.'.format(device.name, device.pk))
                elif len(matches) == 0:
                    self.log_warning('NO MATCH: {} (NetBox site={} ID={}): no Halo site. SKIP.'.format(
                        device.name, source, device.site_id))
                elif len(matches) > 1:
                    self.log_warning('AMBIGUOUS: {} NetBox site={} (ID={}); Halo candidates={}. SKIP.'.format(
                        device.name, source, device.site_id,
                        [(s.get('name'), s.get('id')) for s in matches]))
                else:
                    site = matches[0]
                    self.log_success('MATCH: {} NetBox site={} (ID={}) -> Halo site={} (ID={}).'.format(
                        device.name, source, device.site_id, site.get('name'), site.get('id')))
                    eligible.append((device, site))
                    continue
                skipped += 1
            self.log_info('Site matching summary: {} matched, {} skipped.'.format(len(eligible), skipped))
            if not data['create_assets']:
                self.log_success('Preview complete; no Halo assets created.')
                return
            meta = requests.get(BASE + '/api/AssetType/{}'.format(TYPE_ID), headers=headers, timeout=20)
            meta.raise_for_status()
            mapping = {}
            for f in meta.json().get('fields', []):
                if not isinstance(f, dict):
                    continue
                name = str(f.get('name') or f.get('field_name') or '').strip().casefold()
                fid = f.get('field_id') or f.get('id')
                if name in ('host name', 'ip address', 'last updated', 'netbox id') and fid is not None:
                    number = float(fid)
                    if not number.is_integer():
                        self.log_failure('Invalid Halo field ID for {}.'.format(name))
                        return
                    mapping[name] = int(number)
            if len(mapping) != 4:
                self.log_failure('Incomplete field mapping: {}. No assets created.'.format(mapping))
                return
            created = existing_count = failed = 0
            for device, site in eligible:
                key = 'netbox-device-{}'.format(device.pk)
                lookup = requests.get(BASE + '/api/Asset', headers=headers,
                    params={'search': key, 'assettype_id': TYPE_ID}, timeout=20)
                lookup.raise_for_status()
                records = unpack(lookup.json(), ('assets', 'results'))
                if records is None:
                    self.log_failure('Cannot interpret Halo asset search; stopping to prevent duplicates.')
                    failed += 1
                    break
                if any(isinstance(a, dict) and a.get('inventory_number') == key for a in records):
                    existing_count += 1
                    self.log_info('EXISTS: {}. Skipped.'.format(key))
                    continue
                values = {'host name': device.name or '',
                          'ip address': str(device.primary_ip.address) if device.primary_ip else '',
                          'last updated': device.last_updated.isoformat() if device.last_updated else '',
                          'netbox id': str(device.pk)}
                asset = {'assettype_id': TYPE_ID, 'site_id': int(site['id']),
                         'inventory_number': key,
                         'fields': [{'id': mapping[name], 'value': value} for name, value in values.items()]}
                response = requests.post(BASE + '/api/Asset', headers=headers, json=[asset], timeout=20)
                if not response.ok:
                    failed += 1
                    self.log_failure('CREATE FAILED: {} HTTP {}: {}'.format(key, response.status_code, response.text[:700]))
                    break
                created += 1
                self.log_success('CREATED: {} Halo site={} (ID={}); HTTP {}'.format(
                    key, site.get('name'), site.get('id'), response.status_code))
            self.log_info('Import summary: created={}, already existed={}, site skipped={}, failed={}'.format(
                created, existing_count, skipped, failed))
        except (requests.RequestException, ValueError, TypeError, KeyError) as exc:
            self.log_failure('Stopped: {}. Check API response and configuration.'.format(type(exc).__name__))


script_order = (ImportMerakiToHaloDev,)
