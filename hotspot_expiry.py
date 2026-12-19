"""RouterOS 6 first-login expiry, with no dependency on a running web worker."""
from decimal import Decimal
import re

SCHEDULE = "AndalExpiryV1"


def gigabytes(mb):
    return format(Decimal(mb) / 1024, "f")


def megabytes(value):
    value = value.strip().replace("٫", ".").replace(",", ".")
    if not re.fullmatch(r"\d{1,5}(?:\.\d{1,10})?", value):
        return None
    mb = Decimal(value) * 1024
    if not 1 <= mb <= 10000000:
        return None
    return int(mb.to_integral_value(rounding="ROUND_HALF_UP"))


def tag(days):
    if not 1 <= days <= 3650:
        raise ValueError("invalid validity")
    return f"AS1:{days:04d}:0"


def tagged_days(comment):
    match = re.fullmatch(r"AS1:([0-9]{4}):[0-9]+", str(comment))
    return int(match[1]) if match else None


# RouterOS 6 shows dates as mmm/dd/yyyy. Compute Gregorian days from March 2000
# using integer division. The stored deadline survives disconnects and reboots.
_CLOCK = ''':local asDate [/system clock get date];
:local asTime [:tostr [/system clock get time]];
:local asY [:tonum [:pick $asDate 7 11]];
:local asM (([:find "janfebmaraprmayjunjulaugsepoctnovdec" [:pick $asDate 0 3]] / 3) + 1);
:local asD [:tonum [:pick $asDate 4 6]];
:if (($asY < 2020) || ($asM < 1) || ($asM > 12)) do={ :error "Andal clock"; }
:if ($asM < 3) do={ :set asY ($asY - 1); :set asM ($asM + 12); }
:local asDay (($asY * 365) + ($asY / 4) - ($asY / 100) + ($asY / 400) + ((153 * ($asM - 3) + 2) / 5) + $asD - 730486);
:local asNow (($asDay * 86400) + ([:tonum [:pick $asTime 0 2]] * 3600) + ([:tonum [:pick $asTime 3 5]] * 60) + [:tonum [:pick $asTime 6 8]]);
'''

_EXPIRE = ''':if (($asEnd > 0) && ($asNow >= $asEnd)) do={
    /ip hotspot user set $asId disabled=yes;
    :local asName [/ip hotspot user get $asId name];
    :foreach asSession in=[/ip hotspot active find where user=$asName] do={
        /ip hotspot active remove $asSession;
    }
}
'''
LOGIN = ''':foreach asId in=[/ip hotspot user find where name=$user] do={
    :local asTag [/ip hotspot user get $asId comment];
    :if ([:pick $asTag 0 4] = "AS1:") do={
''' + _CLOCK + '''        :local asEnd [:tonum [:pick $asTag 9 [:len $asTag]]];
        :if ($asEnd = 0) do={
            :local asDays [:tonum [:pick $asTag 4 8]];
            :set asEnd ($asNow + ($asDays * 86400));
            /ip hotspot user set $asId comment=([:pick $asTag 0 9] . $asEnd);
        }
''' + _EXPIRE + '''
    }
}'''
SWEEP = _CLOCK + ''':foreach asId in=[/ip hotspot user find where disabled=no and comment~"^AS1:"] do={
    :do {
        :local asTag [/ip hotspot user get $asId comment];
        :local asEnd [:tonum [:pick $asTag 9 [:len $asTag]]];
''' + _EXPIRE + '''
    } on-error={ :log warning "Andal expiry check failed"; }
}'''


def ready(api, profile):
    """Read only the named hooks. Never install or overwrite RouterOS scripts via API."""
    def matches(path, name, key, expected):
        fields = "name," + key + (",interval,disabled" if key == "on-event" else "")
        rows = list(api.rawCmd(path + "/print", "=.proplist=" + fields, "?name=" + name))
        if len(rows) != 1 or str(rows[0].get("name")) != name:
            return False
        row = rows[0]
        if key == "on-event" and (row.get("disabled") is not False or
                                  str(row.get("interval")) not in {"30s", "00:00:30"}):
            return False
        def normalized(src):
            return [line.strip() for line in src.splitlines() if line.strip()]
        return normalized(str(row.get(key, ""))) == normalized(expected)

    return (matches("/ip/hotspot/user/profile", profile, "on-login", LOGIN)
            and matches("/system/scheduler", SCHEDULE, "on-event", SWEEP))
