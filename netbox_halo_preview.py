"""NetBox 4.5 custom script: inspect the first ten devices before Halo import.
No credentials, outbound requests, or database writes.
"""
from extras.scripts import Script
from dcim.models import Device


class PreviewHaloDevices(Script):
    class Meta:
        name = "Halo DEV - Preview First 10 Devices"
        description = "Read-only preview of the first 10 NetBox devices for Halo DEV mapping."
        commit_default = False

    def run(self, data, commit):
        devices = Device.objects.order_by("pk")[:10]
        count = 0
        for device in devices:
            ip = device.primary_ip
            updated = getattr(device, "last_updated", None)
            self.log_info(
                "NetBox ID: {} | Host Name: {} | IP Address: {} | Last Updated: {}".format(
                    device.pk,
                    device.name or "(unnamed)",
                    str(ip.address) if ip else "(none)",
                    updated.isoformat() if updated else "(none)",
                )
            )
            count += 1
        self.log_success("Previewed {} device(s). No changes made to NetBox or Halo.".format(count))
        return "Preview complete: {} device(s)".format(count)


script_order = (PreviewHaloDevices,)
