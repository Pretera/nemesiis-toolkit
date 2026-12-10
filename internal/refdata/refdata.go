// Package refdata holds fixed-build versions and indicator definitions for CVE-2026-142748 (NemesIIS).
package refdata

// Source: Tenable FAQ, 2026-12-09.
// Authoritative: Microsoft Security Update Guide entry for CVE-2026-142748.
// Not affected: ASP.NET Core and .NET 5 or later.

type FixedBuild struct {
	Framework string
	Version   string
	Note      string
}

var FixedBuilds = []FixedBuild{
	{".NET Framework 4.8.1", "4.8.9366.0", ""},
	{".NET Framework 4.8.1 (Windows 11 26H2)", "4.8.10011.0", ""},
	{".NET Framework 4.8", "4.8.4813.0", ""},
	{".NET Framework 4.6.2 to 4.7.2", "4.7.4152.0", ""},
	{".NET Framework 3.5", "2.0.50727.8990", "Also 2.0.50727.9077 or 2.0.50727.9192 depending on Windows version"},
}

type HuntIndicator struct {
	ID          string
	Description string
}

var HuntIndicators = []HuntIndicator{
	{"WINSXS_ASPX", "Request for an .aspx file under a WinSxS path"},
	{"PATH_TRAVERSAL", "Three or more consecutive /.../ path segments"},
	{"LONG_URI_DOTS", "URI stem longer than 250 characters with a run of three or more dots"},
	{"UNICODE_SMUGGLE", "Unicode right double quotation mark (U+201D) or line separator (U+2028) in the URL"},
	{"COOKIELESS_COMBO", "Cookieless-session token combined with another indicator"},
	{"DROP_FILE_GET", "GET request for /o_ followed by six lowercase alphanumeric characters and .txt"},
	{"NEMESIIS_MARKER", "NEMESIIS-RCE, NEMESIIS-CMD-BEGIN, or NEMESIIS-CMD-END in the request"},
	{"WINSXS_CORRELATION", "Same client IP requesting two or more different WinSxS paths within two seconds"},
}

func IndicatorDescription(id string) string {
	for _, ind := range HuntIndicators {
		if ind.ID == id {
			return ind.Description
		}
	}
	return id
}

var VerdictDescriptions = map[string]string{
	"PROTECTED":                       "Every System.Web.dll is at or above its fixed build and no restart is pending",
	"VULNERABLE":                      "One or more System.Web.dll copies are below the fixed build and IIS with ASP.NET is active",
	"UNPATCHED_PARTIALLY_MITIGATED":   "Unpatched but all managed apps declare targetFramework >= 4.6.2",
	"UNPATCHED_IIS_DISABLED":          "Unpatched but IIS is stopped and disabled",
	"UNPATCHED_ASPNET_NOT_REGISTERED": "Unpatched but ASP.NET is not registered in IIS",
	"UNPATCHED_NO_IIS":                "Unpatched .NET Framework but IIS is not installed",
	"PATCHED_RESTART_REQUIRED":        "Patched on disk but server needs restart",
	"NOT_APPLICABLE":                  "Neither IIS nor ASP.NET (.NET Framework) found",
	"UNKNOWN":                         "Patch state could not be determined",
}

func VerdictNeedsAction(v string) bool {
	switch v {
	case "PROTECTED", "NOT_APPLICABLE":
		return false
	default:
		return true
	}
}

func VerdictHasCompromiseRisk(v string) bool {
	switch v {
	case "VULNERABLE", "UNPATCHED_PARTIALLY_MITIGATED", "PATCHED_RESTART_REQUIRED":
		return true
	default:
		return false
	}
}
