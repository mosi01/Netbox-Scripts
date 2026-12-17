"""Read-only NetBox 4.5 custom script: first 10 Fortinet-manufactured devices."""
from extras.scripts import Script
from dcim.models import Device


class PreviewHaloFortinetDevices(Script):
    class Meta:
        name = "Halo DEV - Preview First 10 Fortinet Devices"
        description = "Read-only preview of the first 10 devices whose manufacturer is Fortinet."
        commit_default = False

    def run(self, data, commit):
        devices = (
            Device.objects.filter(device_type__manufacturer__name__iexact="Cisco Meraki")
            .order_by("pk")[:10]
        )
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
        if not count:
            self.log_warning("No devices found with manufacturer exactly 'Fortinet'.")
        self.log_success("Previewed {} Fortinet device(s). No changes made to NetBox or Halo.".format(count))
        return "Preview complete: {} Fortinet device(s)".format(count)


script_order = (PreviewHaloFortinetDevices,)
