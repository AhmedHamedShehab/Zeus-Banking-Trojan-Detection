rule Zeus_like_Banking_Trojan_Heuristic
{
    meta:
        description = "Heuristic triage for behaviors sometimes associated with banking trojans; not a Zeus family signature"
        author = "Defensive academic lab"
        disclaimer = "False positives expected; never use alone for attribution"
    strings:
        $api1 = "GetAsyncKeyState" ascii wide
        $api2 = "SetWindowsHookEx" ascii wide
        $api3 = "InternetOpenA" ascii wide
        $api4 = "HttpSendRequestA" ascii wide
        $api5 = "RegSetValueExA" ascii wide
        $run1 = "CurrentVersion\\Run" ascii wide nocase
        $browser1 = "Internet Explorer" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of ($api*) and 1 of ($run*, $browser*)
}
