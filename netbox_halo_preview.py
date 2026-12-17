"""NetBox 4.5: read-only Cisco Meraki preview and Halo DEV API discovery.
Enter the Halo client secret using the GUI password field; never embed secrets here.
"""
import requests
from django import forms
from extras.scripts import Script, StringVar
from dcim.models import Device

HALO_BASE = 'https://lindabitsmdev.haloitsm.com'
CLIENT_ID = '1413e610-9a80-4d1f-899b-2bf4a1217752'
TENANT = 'LindabEuropedev'

class TestHaloDevConnection(Script):
    class Meta:
        name = 'Halo DEV - Test API and Preview Cisco Meraki'
        description = 'Read-only: preview first 10 Cisco Meraki devices and discover Halo asset type.'
        commit_default = False

    halo_client_secret = StringVar(
        label='Halo DEV Client Secret',
        description='Enter the Halo DEV API application secret for this test run.',
        widget=forms.PasswordInput(render_value=False),
        required=True,
    )

    def run(self, data, commit):
        devices = Device.objects.filter(
            device_type__manufacturer__name__iexact='Cisco Meraki'
        ).order_by('pk')[:10]
        count = 0
        for device in devices:
            ip = device.primary_ip
            updated = getattr(device, 'last_updated', None)
            self.log_info('ID={} | Host={} | IP={} | Updated={}'.format(
                device.pk, device.name or '(unnamed)',
                str(ip.address) if ip else '(none)',
                updated.isoformat() if updated else '(none)'))
            count += 1
        self.log_info('Cisco Meraki devices previewed: {}'.format(count))

        secret = data['halo_client_secret']
        try:
            response = requests.post(
                HALO_BASE + '/auth/token',
                params={'tenant': TENANT},
                data={'grant_type': 'client_credentials', 'client_id': CLIENT_ID,
                      'client_secret': secret, 'scope': 'all'},
                timeout=15,
            )
            response.raise_for_status()
            token = response.json().get('access_token')
            if not token:
                self.log_failure('Halo authentication returned no access token.')
                return 'Authentication failed.'
            self.log_success('Halo DEV OAuth authentication succeeded.')
            result = requests.get(
                HALO_BASE + '/api/AssetType',
                headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json'},
                params={'search': 'Netbox Test Device'}, timeout=15,
            )
            result.raise_for_status()
            payload = result.json()
            if isinstance(payload, list):
                types = payload
            elif isinstance(payload, dict):
                types = next((payload[k] for k in ('assettypes', 'asset_types', 'results')
                              if isinstance(payload.get(k), list)), [])
            else:
                types = []
            matches = [t for t in types if isinstance(t, dict) and
                       str(t.get('name', '')).casefold() == 'netbox test device']
            if not matches:
                self.log_warning('No exact Netbox Test Device match in API response. Response keys: {}'.format(
                    ', '.join(payload.keys()) if isinstance(payload, dict) else 'list'))
            for item in matches:
                self.log_success('Halo asset type: name={} id={}'.format(item.get('name'), item.get('id')))
                self.log_info('Asset type field metadata keys: {}'.format(', '.join(item.keys())))
            return 'Read-only preview and Halo API discovery complete.'
        except requests.RequestException as exc:
            status = getattr(getattr(exc, 'response', None), 'status_code', None)
            self.log_failure('Halo request failed (HTTP {}): {}'.format(status or 'no response', type(exc).__name__))
            return 'Halo API test failed; inspect worker connectivity and application configuration.'
        except (ValueError, TypeError, KeyError):
            self.log_failure('Halo returned an unexpected JSON response.')
            return 'Halo API response could not be parsed.'

script_order = (TestHaloDevConnection,)
