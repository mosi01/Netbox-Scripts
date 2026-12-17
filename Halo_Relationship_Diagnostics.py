"""NetBox 4.5 custom script: read-only Halo DEV asset relationship inspection."""
import requests
from django import forms
from extras.scripts import Script, StringVar

BASE = 'https://lindabitsmdev.haloitsm.com'
CLIENT_ID = '1413e610-9a80-4d1f-899b-2bf4a1217752'
TENANT = 'LindabEuropedev'

class InspectHaloRelationships(Script):
    class Meta:
        name = 'Halo DEV - Inspect Asset Relationships (v8)'
        description = 'Read-only inspection of Owning Service, Supported By and Technical Owner API data.'
        commit_default = False

    halo_client_secret = StringVar(label='Halo DEV Client Secret', widget=forms.PasswordInput(render_value=False))

    def run(self, data, commit):
        try:
            auth = requests.post(BASE + '/auth/token', params={'tenant': TENANT},
                data={'grant_type': 'client_credentials', 'client_id': CLIENT_ID,
                      'client_secret': data['halo_client_secret'], 'scope': 'all'}, timeout=20)
            auth.raise_for_status()
            headers = {'Authorization': 'Bearer ' + auth.json()['access_token'],
                       'Accept': 'application/json'}
            endpoints = [
                ('Asset type', '/api/AssetType/168', {'includedetails': 'true'}),
                ('Owning Service', '/api/Service/231', None),
                ('Supported By team', '/api/Team/4', None),
                ('Technical Owner agent', '/api/Agent/50', None),
                ('Asset list with services', '/api/Asset', {
                    'assettype_id': 168, 'includeservices': 'true', 'count': 10}),
            ]
            for label, path, params in endpoints:
                response = requests.get(BASE + path, headers=headers, params=params, timeout=20)
                self.log_info('{}: HTTP {}'.format(label, response.status_code))
                if not response.ok:
                    continue
                obj = response.json()
                if isinstance(obj, dict):
                    self.log_info('{} keys: {}'.format(label, sorted(obj.keys())))
                    for key, value in obj.items():
                        if any(term in key.lower() for term in
                               ('service', 'support', 'team', 'technical', 'owner', 'field', 'relation', 'link')):
                            text = repr(value)
                            self.log_info('{} {}: {}'.format(label, key, text[:800]))
                elif isinstance(obj, list):
                    self.log_info('{}: {} entries'.format(label, len(obj)))
                    if obj and isinstance(obj[0], dict):
                        self.log_info('{} first entry keys: {}'.format(label, sorted(obj[0].keys())))
            self.log_success('Read-only inspection finished; no Halo writes.')
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            self.log_failure('Inspection stopped: {}'.format(type(exc).__name__))

script_order = (InspectHaloRelationships,)
