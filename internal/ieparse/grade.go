package ieparse

// SecurityGrade summarizes a Wi-Fi AP's security posture in plain English (A through F).
type SecurityGrade struct {
	Grade        string   `json:"grade"`
	Score        int      `json:"score"`
	PlainSummary string   `json:"plain_summary"`
	Findings     []string `json:"findings,omitempty"`
}

// EvaluateSecurityGrade scores an AP's BeaconIEInfo and Evil Twin status into Grade A..F.
func EvaluateSecurityGrade(info BeaconIEInfo, evilTwin bool) SecurityGrade {
	if evilTwin {
		return SecurityGrade{
			Grade:        "F",
			Score:        5,
			PlainSummary: "Evil Twin suspected: cloned SSID with mismatched AP fingerprint",
			Findings:     appendSupplementalFindings(info, []string{"Evil Twin / Rogue AP clone suspected"}),
		}
	}
	if info.IsOpen {
		return SecurityGrade{
			Grade:        "F",
			Score:        10,
			PlainSummary: "Unencrypted open Wi-Fi: all traffic can be read in plaintext",
			Findings:     appendSupplementalFindings(info, []string{"No encryption (Open network)"}),
		}
	}
	if info.IsWEP {
		return SecurityGrade{
			Grade:        "F",
			Score:        15,
			PlainSummary: "Broken WEP encryption: crackable in minutes",
			Findings:     appendSupplementalFindings(info, []string{"Deprecated WEP encryption"}),
		}
	}
	if hasGradeDWeakness(info) {
		return evaluateGradeD(info)
	}
	if info.IsWPA3 && (info.PMFRequired || info.PMFCapable) {
		return evaluateGradeA(info)
	}
	if info.IsEnterprise || (info.IsWPA2 && (info.PMFCapable || info.PMFRequired)) || info.IsWPA3 {
		return evaluateGradeB(info)
	}
	return evaluateGradeC(info)
}

func hasGradeDWeakness(info BeaconIEInfo) bool {
	return info.IsWPA1 || info.HasTKIP || (info.WPSPresent && !info.WPSLocked)
}

func evaluateGradeD(info BeaconIEInfo) SecurityGrade {
	var findings []string
	score := 42
	summary := "Weak legacy encryption settings expose network to attack"
	if info.IsWPA1 {
		findings = append(findings, "Legacy WPA1 protocol advertised")
		score -= 8
		summary = "Legacy WPA1 protocol is outdated and weak"
	}
	if info.HasTKIP {
		findings = append(findings, "Deprecated TKIP cipher enabled")
		score -= 6
		summary = "Deprecated TKIP cipher weakens frame protection"
	}
	if info.WPSPresent && !info.WPSLocked {
		findings = append(findings, "Unlocked WPS exposes offline/online PIN attack surface")
		score -= 6
		summary = "Unlocked WPS exposes router PIN brute-force risk"
	}
	return SecurityGrade{
		Grade:        "D",
		Score:        max(20, score),
		PlainSummary: summary,
		Findings:     appendSupplementalFindings(info, findings),
	}
}

func evaluateGradeA(info BeaconIEInfo) SecurityGrade {
	findings := []string{"WPA3-SAE with PMF (802.11w) protects against deauth & offline cracking"}
	score := 98
	summary := "Strong modern WPA3 + PMF protection"
	if info.IsWPA2 {
		score = 90
		summary = "Strong WPA2/WPA3 transition mode with PMF enabled"
		findings = append(findings, "WPA2/WPA3 transition mode allows legacy WPA2 clients")
	} else if !info.PMFRequired {
		score = 94
	}
	return SecurityGrade{
		Grade:        "A",
		Score:        score,
		PlainSummary: summary,
		Findings:     appendSupplementalFindings(info, findings),
	}
}

func evaluateGradeB(info BeaconIEInfo) SecurityGrade {
	var findings []string
	score := 80
	summary := "Good WPA2 security with Protected Management Frames (PMF)"
	switch {
	case info.IsEnterprise && (info.PMFCapable || info.PMFRequired):
		score = 88
		summary = "Strong WPA2-Enterprise (802.1X) with PMF enabled"
		findings = append(findings, "802.1X Enterprise authentication", "PMF (802.11w) enabled")
	case info.IsEnterprise:
		score = 78
		summary = "Good WPA2-Enterprise (802.1X) authentication; enable PMF"
		findings = append(findings, "802.1X Enterprise authentication", "PMF (802.11w) not advertised")
	case info.IsWPA3:
		score = 80
		summary = "WPA3 advertised without PMF capability flag"
		findings = append(findings, "WPA3 advertised without PMF flag")
	default:
		findings = append(findings, "WPA2-CCMP with PMF (802.11w) enabled")
	}
	return SecurityGrade{
		Grade:        "B",
		Score:        score,
		PlainSummary: summary,
		Findings:     appendSupplementalFindings(info, findings),
	}
}

func evaluateGradeC(info BeaconIEInfo) SecurityGrade {
	findings := []string{
		"WPA2-PSK without PMF (802.11w): vulnerable to deauth frames",
		"Offline PMKID / 4-way handshake dictionary attack possible on weak passphrases",
	}
	return SecurityGrade{
		Grade:        "C",
		Score:        62,
		PlainSummary: "Standard WPA2-PSK without PMF; enable WPA3 or PMF if supported",
		Findings:     appendSupplementalFindings(info, findings),
	}
}

func appendSupplementalFindings(info BeaconIEInfo, base []string) []string {
	if info.WPSPresent && info.WPSLocked {
		base = append(base, "WPS advertised (AP setup locked)")
	}
	if info.HiddenSSID {
		base = append(base, "Hidden SSID (does not add cryptographic security)")
	}
	return base
}
