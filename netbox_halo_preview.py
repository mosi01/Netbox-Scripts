"""NetBox 4.5 Custom Script: create/update up to 10 Cisco Meraki devices in Halo DEV.

Safety: no writes unless explicitly enabled. Requires unambiguous site, service,
team, and asset identification. Does not modify NetBox. Halo writes are external.
"""
import requests
from django import forms
from extras.scripts import Script, StringVar, BooleanVar
from dcim.models import Device

BASE = 'https://lindabitsmdev.haloitsm.com'
CLIENT_ID = '1413e610-9a80-4d1f-899b-2bf4a1217752'
TENANT = 'LindabEuropedev'
ASSET_TYPE_ID = 168
SERVICE_NAME = 'Infrastructure - Networking'
TEAM_NAME = 'Infra-Network'
TECHNICAL_OWNER_NAME = 'Simon Möller Ahlquist'
FIELD_NAMES = ('host name', 'ip address', 'last updated', 'netbox id')


def norm(value):
    return str(value or '').strip().casefold()


def array(payload, keys):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in keys:
            if isinstance(payload.get(key), list):
                return payload[key]
    return None


def number(value):
    n = float(value)
    if not n.is_integer():
        raise ValueError('Noninteger identifier')
    return int(n)


class MerakiHaloUpsert(Script):
    class Meta:
        name = 'Halo DEV - Meraki Create and Update (v7)'
        description = 'Create missing and update existing Cisco Meraki test assets; resolve site through region hierarchy.'
        commit_default = False

    halo_client_secret = StringVar(label='Halo DEV Client Secret',
        widget=forms.PasswordInput(render_value=False))
    apply_changes = BooleanVar(label='Create and update Halo DEV assets', default=False,
        description='Enable for real Halo writes. NetBox Commit does not roll back Halo API changes.')

    def get(self, path, headers, params=None):
        response = requests.get(BASE + '/api/' + path, headers=headers,
                                params=params, timeout=25)
        response.raise_for_status()
        return response.json()

    def unique_named(self, payload, keys, name, label):
        records = array(payload, keys)
        if records is None:
            self.log_failure('{} response not understood; stopping.'.format(label))
            return None
        matches = [x for x in records if isinstance(x, dict) and norm(x.get('name')) == norm(name)]
        if len(matches) != 1 or matches[0].get('id') is None:
            self.log_failure('{} {!r}: {} matches; stopping.'.format(label, name, len(matches)))
            return None
        return matches[0]

    def resolve_site(self, device, sites):
        site = device.site
        if not site:
            self.log_warning('{}: no NetBox site. SKIP.'.format(device.name))
            return None
        candidates = [('Site', site.name, site.pk)]
        region, seen = site.region, set()
        while region:
            if region.pk in seen:
                self.log_failure('{}: cyclic region hierarchy. SKIP.'.format(device.name))
                return None
            seen.add(region.pk)
            candidates.append(('Region', region.name, region.pk))
            region = region.parent
        for kind, name, pk in candidates:
            matches = [s for s in sites if isinstance(s, dict) and norm(s.get('name')) == norm(name)]
            self.log_info('{}: {} {} (NetBox ID {}) => Halo matches {}'.format(
                device.name, kind, name, pk,
                [(s.get('name'), s.get('id'), s.get('client_id')) for s in matches]))
            if len(matches) > 1:
                self.log_warning('{}: ambiguous site match. SKIP.'.format(device.name))
                return None
            if len(matches) == 1:
                self.log_success('{}: matched Halo site {} (ID {}).'.format(
                    device.name, matches[0].get('name'), matches[0].get('id')))
                return matches[0]
        self.log_warning('{}: no site or region match. SKIP.'.format(device.name))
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
                      'client_secret': data['halo_client_secret'], 'scope': 'all'}, timeout=25)
            auth.raise_for_status()
            headers = {'Authorization': 'Bearer ' + auth.json()['access_token'],
                       'Accept': 'application/json'}
            sites = array(self.get('Site', headers, {'page_size': 1000}), ('sites', 'results'))
            if sites is None:
                self.log_failure('Halo sites response unrecognized.')
                return
            service = self.unique_named(self.get('Service', headers, {'search': SERVICE_NAME}),
                                        ('services', 'results'), SERVICE_NAME, 'Owning Service')
            team = self.unique_named(self.get('Team', headers, {'search': TEAM_NAME}),
                                     ('teams', 'results'), TEAM_NAME, 'Supported By team')
            agents_payload = self.get('Agent', headers, {'search': TECHNICAL_OWNER_NAME})
            agents = array(agents_payload, ('agents', 'results'))
            if agents is None:
                self.log_failure('Halo Agent response not understood; no writes.')
                return
            owner_matches = [a for a in agents if isinstance(a, dict) and
                             norm(a.get('name')) == norm(TECHNICAL_OWNER_NAME)]
            if len(owner_matches) != 1 or owner_matches[0].get('id') is None:
                self.log_failure('Technical Owner {}: {} exact Halo Agent matches; no writes.'.format(
                    TECHNICAL_OWNER_NAME, len(owner_matches)))
                return
            owner = owner_matches[0]
            self.log_info('Technical Owner {} -> Halo Agent ID={}'.format(
                TECHNICAL_OWNER_NAME, owner['id']))
            if service is None or team is None:
                return
            self.log_info('Owning Service {} ID={} | Supported By {} ID={}'.format(
                SERVICE_NAME, service['id'], TEAM_NAME, team['id']))
            metadata = self.get('AssetType/{}'.format(ASSET_TYPE_ID), headers)
            field_ids = {}
            for field in metadata.get('fields', []):
                if not isinstance(field, dict):
                    continue
                name = norm(field.get('name') or field.get('field_name'))
                raw = field.get('field_id') or field.get('id')
                if name in FIELD_NAMES and raw is not None:
                    field_ids[name] = number(raw)
            if len(field_ids) != 4:
                self.log_failure('Missing Halo asset fields: {}'.format(field_ids))
                return
            # Identify the real writable keys from an existing Halo asset.
            # We will not guess the service/team relationship schema.
            existing_sample = None
            for device in devices:
                response = self.get('Asset', headers,
                    {'inventory_number': 'netbox-device-{}'.format(device.pk),
                     'assettype_id': ASSET_TYPE_ID, 'page_size': 100})
                matches = array(response, ('assets', 'results'))
                if matches is None:
                    self.log_failure('Halo asset search response unrecognized. No writes.')
                    return
                matches = [a for a in matches if isinstance(a, dict) and
                           (norm(a.get('inventory_number')) == norm('netbox-device-{}'.format(device.pk))
                            or norm(a.get('inventory_number')) == norm(device.name))]
                if matches:
                    existing_sample = self.get('Asset/{}'.format(number(matches[0]['id'])), headers)
                    break
            if existing_sample is None:
                self.log_warning('No existing sample asset found to verify service/team API keys. No writes.')
                return
            self.log_info('Existing asset API property names: {}'.format(sorted(existing_sample.keys())))
            self.log_info('Existing asset service/team-related values: {}'.format({
                k: v for k, v in existing_sample.items()
                if ('service' in k.lower() or 'support' in k.lower() or 'team' in k.lower())
                and isinstance(v, (str, int, float, bool, type(None)))}))
            # Known keys are accepted only if exposed by this tenant's asset schema.
            service_key = next((k for k in ('owningservice_id', 'owning_service_id')
                                if k in existing_sample), None)
            team_key = next((k for k in ('supportteam_id', 'supportedby_id', 'supported_by_id')
                             if k in existing_sample), None)
            owner_key = next((k for k in ('technicalowner_id', 'technical_owner_id')
                              if k in existing_sample), None)
            if not owner_key:
                self.log_failure('Technical Owner API property not identified. No writes. Send asset property names.')
                return
            if not service_key or not team_key:
                self.log_failure('Cannot confirm Owning Service / Supported By API property names. No writes. Send the logged keys for mapping.')
                return
            self.log_info('Using relationship keys {} and {}'.format(service_key, team_key))
            created = updated = skipped = failed = 0
            for device in devices:
                site = self.resolve_site(device, sites)
                if site is None:
                    skipped += 1
                    continue
                key = 'netbox-device-{}'.format(device.pk)
                result = self.get('Asset', headers, {'inventory_number': key,
                                  'assettype_id': ASSET_TYPE_ID, 'page_size': 100})
                matches = array(result, ('assets', 'results'))
                if matches is None:
                    self.log_failure('Asset search format unknown; stopping.')
                    failed += 1
                    break
                exact = [a for a in matches if isinstance(a, dict) and
                         norm(a.get('inventory_number')) in (norm(key), norm(device.name))]
                if len(exact) > 1:
                    self.log_warning('{}: multiple Halo matches. SKIP.'.format(device.name))
                    skipped += 1
                    continue
                values = {'host name': device.name or '',
                          'ip address': str(device.primary_ip.address) if device.primary_ip else '',
                          'last updated': device.last_updated.isoformat() if device.last_updated else '',
                          'netbox id': str(device.pk)}
                payload = {'assettype_id': ASSET_TYPE_ID, 'site_id': number(site['id']),
                           'inventory_number': device.name, service_key: number(service['id']),
                           team_key: number(team['id']), owner_key: number(owner['id']),
                           'fields': [{'id': field_ids[k], 'value': v} for k, v in values.items()]}
                if exact:
                    payload['id'] = number(exact[0]['id'])
                if not data['apply_changes']:
                    self.log_info('PREVIEW {} {} | Asset Tag={} | Site={} | Service={} | Supported By={} | Technical Owner={}'.format(
                        'UPDATE' if exact else 'CREATE', device.name, device.name,
                        site.get('name'), SERVICE_NAME, TEAM_NAME, TECHNICAL_OWNER_NAME))
                    continue
                response = requests.post(BASE + '/api/Asset', headers=headers,
                                         json=[payload], timeout=25)
                if not response.ok:
                    failed += 1
                    self.log_failure('{} failed HTTP {}: {}'.format(
                        device.name, response.status_code, response.text[:700]))
                    break
                if exact:
                    updated += 1
                else:
                    created += 1
                self.log_success('{} {} HTTP {}'.format(
                    'UPDATED' if exact else 'CREATED', device.name, response.status_code))
            self.log_info('Summary: created={} updated={} skipped={} failed={}'.format(
                created, updated, skipped, failed))
        except (requests.RequestException, ValueError, TypeError, KeyError, AttributeError) as exc:
            self.log_failure('Stopped: {}. Inspect the log and API configuration.'.format(type(exc).__name__))


script_order = (MerakiHaloUpsert,)
