"""Read-only Halo DEV asset inspector for NetBox 4.5 Custom Scripts."""
import requests
from django import forms
from extras.scripts import Script, StringVar

BASE = 'https://lindabitsmdev.haloitsm.com'
CLIENT_ID = '1413e610-9a80-4d1f-899b-2bf4a1217752'
TENANT = 'LindabEuropedev'


class InspectHaloAsset(Script):
    class Meta:
        name = 'Halo DEV - Inspect Asset by Tag'
        description = 'Read-only inspection of a Halo asset by its exact Asset Tag.'
        commit_default = False

    api_secret = StringVar(
        label='API Secret',
        widget=forms.PasswordInput(render_value=False),
        description='Halo DEV application Client Secret. Do not include it in logs.',
    )
    asset_tag = StringVar(
        label='Halo Asset Tag',
        description='Exact Asset Tag, for example netbox-device-3898 or SE86CMS1982.',
    )

    def run(self, data, commit):
        tag = data['asset_tag'].strip()
        if not tag:
            self.log_failure('Halo Asset Tag cannot be empty.')
            return
        try:
            auth = requests.post(
                BASE + '/auth/token', params={'tenant': TENANT},
                data={'grant_type': 'client_credentials', 'client_id': CLIENT_ID,
                      'client_secret': data['api_secret'], 'scope': 'all'},
                timeout=20,
            )
            auth.raise_for_status()
            token = auth.json().get('access_token')
            if not token:
                self.log_failure('Halo did not return an access token.')
                return
            headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/json'}
            response = requests.get(
                BASE + '/api/Asset', headers=headers,
                params={'inventory_number': tag, 'page_size': 100}, timeout=20,
            )
            response.raise_for_status()
            payload = response.json()
            if isinstance(payload, list):
                records = payload
            elif isinstance(payload, dict) and isinstance(payload.get('assets'), list):
                records = payload['assets']
            else:
                self.log_failure('Unrecognized Halo asset search response.')
                return
            matches = [asset for asset in records if isinstance(asset, dict)
                       and str(asset.get('inventory_number', '')).strip().casefold() == tag.casefold()]
            if len(matches) != 1:
                self.log_warning('Exact Asset Tag {!r}: {} matches. No asset inspected.'.format(tag, len(matches)))
                return
            asset_id = matches[0].get('id')
            if asset_id is None:
                self.log_failure('Matching asset has no ID.')
                return
            self.log_success('Found Asset Tag={!r}; Halo Asset ID={}'.format(tag, asset_id))
            for label, params in (
                ('Default', None),
                ('Detailed', {'includedetails': 'true', 'includeservices': 'true',
                              'includeassetfields': 'true'}),
            ):
                result = requests.get(
                    BASE + '/api/Asset/{}'.format(int(asset_id)),
                    headers=headers, params=params, timeout=20,
                )
                self.log_info('{} request: HTTP {}'.format(label, result.status_code))
                result.raise_for_status()
                obj = result.json()
                if not isinstance(obj, dict):
                    self.log_warning('{} response is not an object.'.format(label))
                    continue
                self.log_info('{} property names: {}'.format(label, sorted(obj.keys())))
                for key, value in obj.items():
                    if any(part in key.lower() for part in
                           ('owner', 'service', 'support', 'team', 'field', 'relation', 'link', 'site')):
                        self.log_info('{} {} = {}'.format(label, key, repr(value)[:1500]))
            self.log_success('Inspection completed. No changes made.')
        except requests.RequestException as exc:
            status = getattr(getattr(exc, 'response', None), 'status_code', None)
            self.log_failure('Halo request failed: HTTP {}, {}'.format(status or 'unknown', type(exc).__name__))
        except (ValueError, TypeError, KeyError):
            self.log_failure('Unexpected Halo API response format.')


script_order = (InspectHaloAsset,)
