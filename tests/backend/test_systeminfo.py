"""systeminfo's output, as a Defender for Endpoint package carries it. All hosts and dates are invented."""

from __future__ import annotations

import io
import zipfile

import pytest

from services.ingest.package import PackageSource
from services.parsers import systeminfo
from services.parsers.mail.common import ParseContext

ENGLISH = """
Host Name:                 WEB01
OS Name:                   Microsoft Windows Server 2022 Standard
OS Version:                10.0.20348 N/A Build 20348
OS Manufacturer:           Microsoft Corporation
OS Configuration:          Member Server
OS Build Type:             Multiprocessor Free
Registered Owner:          Windows User
Product ID:                00454-00000-00001-AA000
Original Install Date:     3/14/2025, 9:12:44 AM
System Boot Time:          {boot}
System Manufacturer:       Example, Inc.
BIOS Version:              Example BIOS 1.0, 11/12/2020
System Locale:             en-us;English (United States)
Time Zone:                 {zone}
Domain:                    northstar.example
Hotfix(s):                 2 Hotfix(s) Installed.
                           [01]: KB5000001
                           [02]: KB5000002
Network Card(s):           1 NIC(s) Installed.
                           [01]: Example Ethernet Adapter
                                 Connection Name: Ethernet0
                                 [01]: 192.0.2.10
"""

FRENCH = """
Nom de l'hôte:                              WEB02
Nom du système d'exploitation:              Microsoft Windows Server 2019 Standard
Version du système:                         10.0.17763 N/A Build 17763
Fabricant du système d'exploitation:        Microsoft Corporation
Configuration du système d'exploitation:    Serveur membre
Type de version du système d'exploitation:  Multiprocessor Free
Propriétaire enregistré:                    Utilisateur Windows
Identificateur de produit:                  00429-00000-00001-AA000
Date d'installation originale:              03/04/2025, 09:12:44
Heure de démarrage du système:              06/12/2026, 15:31:10
Option régionale du système:                fr;Français (France)
Fuseau horaire:                             (UTC+01:00) Bruxelles, Copenhague, Madrid, Paris
Correctif(s):                               1 Corrections installées.
                                            [01]: KB5000003
"""


def english(boot="12/16/2026, 4:31:10 PM", zone="(UTC-05:00) Eastern Time (US & Canada)"):
    return ENGLISH.format(boot=boot, zone=zone).splitlines()


def test_the_host_its_version_last_start_and_updates_are_read():
    record = systeminfo.parse(english())

    assert (record["HostName"], record["OSBuild"], record["Updates"]) == ("WEB01", 20348, ["KB5000001", "KB5000002"])
    assert record["BootTimeReadings"] == ["2026-12-16T21:31:10Z"]
    assert record["BootTimeToleranceMinutes"] == 60


def test_the_french_output_is_read_in_its_own_date_order():
    record = systeminfo.parse(FRENCH.splitlines())

    assert (record["HostName"], record["OSBuild"], record["Updates"]) == ("WEB02", 17763, ["KB5000003"])
    assert record["BootTimeReadings"] == ["2026-12-06T14:31:10Z"]


def test_a_start_whose_day_and_month_cannot_be_told_apart_keeps_both_readings():
    # a 24-hour date on an American Windows: neither the language nor the numbers settle the order
    lines = [line.replace("3/14/2025, 9:12:44 AM", "03/04/2025, 09:12:44") for line in english("06/12/2026, 15:31:10", "(UTC) Coordinated Universal Time")]
    record = systeminfo.parse(lines)

    assert record["BootTimeReadings"] == ["2026-12-06T15:31:10Z", "2026-06-12T15:31:10Z"]
    assert record["BootTimeToleranceMinutes"] == 0


def test_a_missing_update_list_is_not_an_empty_one():
    record = systeminfo.parse([line for line in english() if "KB" not in line and "Hotfix" not in line])

    assert record["UpdatesListed"] is False


@pytest.mark.parametrize("text", ["", "Host Name: WEB01\n", "Item 1 : value\n" * 40, "Key:   value\n" * 40])
def test_other_text_is_not_taken_for_it(text):
    assert systeminfo.parse(text.splitlines()) is None


def package(tmp_path, members):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    source = PackageSource("pkg.zip", None, out.getvalue(), str(tmp_path), ParseContext(analyze_attachments=False))
    return list(source), source


def test_every_row_of_a_defender_package_names_the_host_systeminfo_gives(tmp_path):
    rows, _source = package(
        tmp_path,
        {
            "Processes/Processes.csv": "Name,ProcessId\nw3wp.exe,10\n",
            "System Information/SystemInformation.txt": "\n".join(english()).encode("utf-16"),
        },
    )

    assert {r["computer"] for r in rows} == {"WEB01"}
    system = next(r for r in rows if r["artifactType"] == "system")
    assert "last start 12/16/2026" in system["summary"] and "2 updates listed" in system["summary"]


def test_packages_side_by_side_in_one_archive_keep_their_own_host(tmp_path):
    def inner(lines, name):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("Services/Services.csv", f"Name,State\n{name},Running\n")
            z.writestr("System Information/SystemInformation.txt", "\n".join(lines))
        return out.getvalue()

    rows, _source = package(tmp_path, {"a.zip": inner(english(), "one"), "b.zip": inner(FRENCH.splitlines(), "two")})

    assert {(r["serviceName"], r["computer"]) for r in rows if r["artifactType"] == "service"} == {("one", "WEB01"), ("two", "WEB02")}


def test_who_the_computer_belongs_to_is_read_by_its_place_whatever_the_language():
    lines = [
        "",
        "Hostname: SRV-7",
        "Betriebssystemname: Microsoft Windows Server 2022",
        "Betriebssystemversion: 10.0.20348 N/A Build 20348",
        "Hersteller: Microsoft Corporation",
        "Konfiguration: Mitgliedsserver",
        "Buildtyp: Multiprocessor Free",
        "Registrierter Besitzer:   Ada Example",
        "Registrierte Organisation:   Northstar",
        "Produkt-ID: 00454-00000-00001-AA000",
        "Installationsdatum: 14.03.2025, 09:12:44",
        "Domäne: north.lan",
        "Anmeldeserver: \\\\NSDC01",
    ]
    record = systeminfo.parse(lines)
    assert [record[k] for k in ("RegisteredOwner", "RegisteredOrganization", "DomainName", "LogonServer")] == [
        "Ada Example",
        "Northstar",
        "north.lan",
        "NSDC01",
    ]
    # nothing is made up when the lines are not all there, or say no name
    assert "RegisteredOwner" not in systeminfo.parse(FRENCH.splitlines())
    lines[7], lines[8] = "Registrierter Besitzer:   Windows-Benutzer", "Registrierte Organisation:"
    assert not {"RegisteredOwner", "RegisteredOrganization"} & systeminfo.parse(lines).keys()
