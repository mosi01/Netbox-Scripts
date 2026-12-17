"""NetBox 4.5 custom script: Cisco Meraki to Halo DEV, site/region ancestor matching."""
import requests
from django import forms
from extras.scripts import Script, StringVar, BooleanVar
from dcim.models import Device

BASE = 'https://lindabitsmdev.haloitsm.com'
CLIENT_ID = '1413e610-9a80-4d1f-899b-2bf4a1217752'
TENANT = 'LindabEuropedev'
ASSET_TYPE_ID = 168
FIELD_NAMES = ('host name', 'ip address', 'last updated', 'netbox id')


def get_list(payload, keys):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in keys:
            if isinstance(payload.get(key), list):
                return payload[key]
    return None


def norm(value):
    return str(value or '').strip().casefold()


class ImportMerakiToHaloDev(Script):
    class Meta:
        name = 'Halo DEV - Meraki Import with Region Hierarchy (v5)'
        description = 'Match NetBox site, region, then parent regions to Halo site; import only unique matches.'
        commit_default = False

    halo_client_secret = StringVar(label='Halo DEV Client Secret',
                                   widget=forms.PasswordInput(render_value=False))
    create_assets = BooleanVar(label='Create assets in Halo DEV', default=False,
        description='External Halo API writes cannot be undone by the NetBox Commit switch.')

    def find_site(self, device, halo_sites):
        site = device.site
        candidates = []
        if site:
            candidates.append(('Site', site.name, site.pk))
            region = site.region
            visited = set()
            while region is not None:
                if region.pk in visited:
                    self.log_failure('{}: cyclic NetBox region hierarchy; skip.'.format(device.name))
                    return None
                visited.add(region.pk)
                candidates.append(('Region', region.name, region.pk))
                region = region.parent
        for level, name, netbox_id in candidates:
            matches = [h for h in halo_sites if isinstance(h, dict) and norm(h.get('name')) == norm(name)]
            self.log_info('{}: check {} {} (NetBox ID={}) -> {} Halo match(es) {}'.format(
                device.name, level, name, netbox_id, len(matches),
                [(h.get('name'), h.get('id'), h.get('client_id')) for h in matches]))
            if len(matches) > 1:
                self.log_warning('{}: ambiguous {} match; SKIP (no parent fallback).'.format(device.name, name))
                return None
            if len(matches) == 1:
                selected = matches[0]
                if selected.get('id') is None:
                    self.log_warning('{}: matched Halo site lacks ID; SKIP.'.format(device.name))
                    return None
                self.log_success('{}: MATCH {} {} (NetBox ID={}) -> Halo {} (ID={}, Client ID={})'.format(
                    device.name, level, name, netbox_id, selected.get('name'),
                    selected.get('id'), selected.get('client_id')))
                return selected
        self.log_warning('{}: NO MATCH across Site/Region hierarchy; SKIP.'.format(device.name))
        return None

    def run(self, data, commit):
        devices = list(Device.objects.filter(
            device_type__manufacturer__name__iexact='Cisco Meraki').order_by('pk')[:10])
        for device in devices:
            self.log_info('Device ID={} Host={} Site={} (ID={}) IP={}'.format(
                device.pk, device.name, device.site.name if device.site else '(none)',
                device.site_id, str(device.primary_ip.address) if device.primary_ip else '(none)'))
        if not devices:
            self.log_warning('No Cisco Meraki devices found.')
            return
        try:
            auth = requests.post(BASE + '/auth/token', params={'tenant': TENANT},
                data={'grant_type': 'client_credentials', 'client_id': CLIENT_ID,
                      'client_secret': data['halo_client_secret'], 'scope': 'all'}, timeout=20)
            auth.raise_for_status()
            headers = {'Authorization': 'Bearer ' + auth.json()['access_token'],
                       'Accept': 'application/json'}
            result = requests.get(BASE + '/api/Site', headers=headers,
                                  params={'page_size': 1000}, timeout=20)
            result.raise_for_status()
            sites = get_list(result.json(), ('sites', 'results'))
            if sites is None:
                self.log_failure('Halo site response format unrecognized. No assets created.')
                return
            self.log_info('Halo sites returned: {}'.format(len(sites)))
            for site in sites:
                if isinstance(site, dict):
                    self.log_info('Halo Site={} | ID={} | Client ID={}'.format(
                        site.get('name'), site.get('id'), site.get('client_id')))
            eligible = []
            for device in devices:
                site = self.find_site(device, sites)
                if site is not None:
                    eligible.append((device, site))
            skipped = len(devices) - len(eligible)
            self.log_info('Site summary: matched={} skipped={}'.format(len(eligible), skipped))
            if not data['create_assets']:
                self.log_success('Preview only: no Halo assets created.')
                return
            if not eligible:
                self.log_warning('No eligible devices; no Halo writes.')
                return
            metadata = requests.get(BASE + '/api/AssetType/{}'.format(ASSET_TYPE_ID),
                                    headers=headers, timeout=20)
            metadata.raise_for_status()
            field_ids = {}
            for field in metadata.json().get('fields', []):
                if not isinstance(field, dict):
                    continue
                name = norm(field.get('name') or field.get('field_name'))
                value = field.get('field_id') or field.get('id')
                if name in FIELD_NAMES and value is not None:
                    number = float(value)
                    if not number.is_integer():
                        self.log_failure('Invalid Halo field ID for {}.'.format(name))
                        return
                    field_ids[name] = int(number)
            self.log_info('Halo field IDs: {}'.format(field_ids))
            if len(field_ids) != len(FIELD_NAMES):
                self.log_failure('Missing Halo field IDs. No assets created.')
                return
            created = existed = failed = 0
            for device, site in eligible:
                key = 'netbox-device-{}'.format(device.pk)
                lookup = requests.get(BASE + '/api/Asset', headers=headers,
                    params={'search': key, 'assettype_id': ASSET_TYPE_ID}, timeout=20)
                lookup.raise_for_status()
                found = get_list(lookup.json(), ('assets', 'results'))
                if found is None:
                    self.log_failure('Unrecognized Halo asset lookup; stopping to avoid duplicates.')
                    failed += 1
                    break
                if any(isinstance(a, dict) and a.get('inventory_number') == key for a in found):
                    existed += 1
                    self.log_info('{} already exists; skipped.'.format(key))
                    continue
                values = {'host name': device.name or '',
                          'ip address': str(device.primary_ip.address) if device.primary_ip else '',
                          'last updated': device.last_updated.isoformat() if device.last_updated else '',
                          'netbox id': str(device.pk)}
                asset = {'assettype_id': ASSET_TYPE_ID, 'site_id': int(site['id']),
                         'inventory_number': key,
                         'fields': [{'id': field_ids[name], 'value': value}
                                    for name, value in values.items()]}
                response = requests.post(BASE + '/api/Asset', headers=headers,
                                         json=[asset], timeout=20)
                if not response.ok:
                    failed += 1
                    self.log_failure('CREATE FAILED {} HTTP {}: {}'.format(
                        key, response.status_code, response.text[:700]))
                    break
                created += 1
                self.log_success('CREATED {} -> Halo Site {} (ID={}), HTTP {}'.format(
                    key, site.get('name'), site.get('id'), response.status_code))
            self.log_info('Import summary: created={} existed={} skipped_site={} failed={}'.format(
                created, existed, skipped, failed))
        except (requests.RequestException, ValueError, TypeError, KeyError) as exc:
            self.log_failure('Stopped: {}. Inspect connectivity and Halo API response.'.format(type(exc).__name__))


script_order = (ImportMerakiToHaloDev,)
