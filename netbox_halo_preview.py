import requests
from django import forms
from extras.scripts import Script, StringVar, BooleanVar
from dcim.models import Device

BASE = "https://lindabitsmdev.haloitsm.com"
CLIENT_ID = "1413e610-9a80-4d1f-899b-2bf4a1217752"
TENANT = "LindabEuropedev"
TYPE_ID = 168

def rows(payload, keys):
    if isinstance(payload, list): return payload
    if isinstance(payload, dict):
        for key in keys:
            if isinstance(payload.get(key), list): return payload[key]
    return []

class ImportMerakiToHaloDev(Script):
    class Meta:
        name = "Halo DEV - Import 10 Meraki Devices (Dynamic Site)"
        description = "Test import of 10 Cisco Meraki devices; optional dynamic Halo site mapping."
        commit_default = False

    halo_client_secret = StringVar(label="Halo DEV Client Secret", widget=forms.PasswordInput(render_value=False))
    create_assets = BooleanVar(label="Create assets in Halo DEV", default=False)

    def run(self, data, commit):
        devices = list(Device.objects.filter(device_type__manufacturer__name__iexact="Cisco Meraki").order_by("pk")[:10])
        for d in devices:
            self.log_info("NetBox ID={} Host={} Site={} IP={}".format(d.pk, d.name, d.site.name if d.site else "(none)", str(d.primary_ip.address) if d.primary_ip else "(none)"))
        if not data["create_assets"]:
            self.log_info("Preview only. Enable Create assets in Halo DEV to send API writes.")
            return
        try:
            r = requests.post(BASE + "/auth/token", params={"tenant": TENANT}, data={"grant_type":"client_credentials", "client_id":CLIENT_ID, "client_secret":data["halo_client_secret"], "scope":"all"}, timeout=20)
            r.raise_for_status()
            headers={"Authorization":"Bearer " + r.json()["access_token"], "Accept":"application/json"}
            r=requests.get(BASE + "/api/AssetType/{}".format(TYPE_ID), headers=headers, timeout=20)
            r.raise_for_status()
            fields=r.json().get("fields", [])
            mapping={}
            for f in fields:
                if not isinstance(f, dict): continue
                name=str(f.get("name") or f.get("field_name") or "").strip().casefold()
                fid=f.get("field_id") or f.get("id")
                if name in ("host name","ip address","last updated","netbox id") and fid is not None: mapping[name]=fid
            self.log_info("Discovered field IDs: {}".format(mapping))
            if len(mapping)!=4:
                self.log_failure("Cannot safely map all four Halo fields. No assets created.")
                return
            r=requests.get(BASE + "/api/Site", headers=headers, params={"page_size":1000}, timeout=20)
            r.raise_for_status()
            sites=rows(r.json(), ("sites","results"))
            if not sites: self.log_warning("No Halo sites returned; proceeding without site IDs.")
            for d in devices:
                key="netbox-device-{}".format(d.pk)
                r=requests.get(BASE + "/api/Asset", headers=headers, params={"search":key,"assettype_id":TYPE_ID}, timeout=20)
                r.raise_for_status()
                payload=r.json()
                if not isinstance(payload, list) and not any(isinstance(payload.get(k),list) for k in ("assets","results")):
                    self.log_failure("Unrecognized asset search response. Stopping to prevent duplicates.")
                    return
                matches=[a for a in rows(payload,("assets","results")) if isinstance(a,dict) and a.get("inventory_number")==key]
                if matches:
                    self.log_info("Already exists: {}. Skipping.".format(key))
                    continue
                site_name=d.site.name if d.site else None
                matched=[s for s in sites if isinstance(s,dict) and site_name and str(s.get("name","")).casefold()==site_name.casefold()]
                if site_name and len(matched)==0: self.log_warning("{}: no Halo match for site {}. Omitting site.".format(d.name,site_name))
                elif len(matched)>1: self.log_warning("{}: multiple Halo sites named {}. Omitting site.".format(d.name,site_name))
                elif not site_name: self.log_info("{}: no NetBox site. Omitting site.".format(d.name))
                values={"host name":d.name or "", "ip address":str(d.primary_ip.address) if d.primary_ip else "", "last updated":d.last_updated.isoformat() if d.last_updated else "", "netbox id":str(d.pk)}
                asset={"assettype_id":TYPE_ID,"inventory_number":key,"fields":[{"id":mapping[k],"value":v} for k,v in values.items()]}
                if len(matched)==1 and matched[0].get("id") is not None: asset["site_id"]=matched[0]["id"]
                r=requests.post(BASE + "/api/Asset",headers=headers,json=[asset],timeout=20)
                if not r.ok:
                    self.log_failure("Create {} failed HTTP {}: {}".format(key,r.status_code,r.text[:350]))
                    return
                self.log_success("Halo accepted create {} HTTP {}".format(key,r.status_code))
        except (requests.RequestException,ValueError,KeyError,TypeError) as exc:
            self.log_failure("Stopped: {}".format(type(exc).__name__))

script_order=(ImportMerakiToHaloDev,)
